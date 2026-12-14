// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#include "async_resp.hpp"
#include "http/http_connection.hpp"
#include "http/http_request.hpp"
#include "http/http_response.hpp"
#include "http_connect_types.hpp"
#include "test_stream.hpp"

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/beast/_experimental/test/stream.hpp>
#include <boost/beast/http/field.hpp>
#include <boost/beast/http/verb.hpp>

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include "gtest/gtest.h"
namespace crow
{

struct FakeHandler
{
    template <typename Adaptor>
    static void handleUpgrade(
        const std::shared_ptr<Request>& /*req*/,
        const std::shared_ptr<bmcweb::AsyncResp>& /*asyncResp*/,
        Adaptor&& /*adaptor*/)
    {
        // Handle Upgrade should never be called
        EXPECT_FALSE(true);
    }

    void handle(const std::shared_ptr<Request>& req,
                const std::shared_ptr<bmcweb::AsyncResp>& /*asyncResp*/)
    {
        EXPECT_EQ(req->method(), boost::beast::http::verb::get);
        EXPECT_EQ(req->target(), "/");
        EXPECT_EQ(req->getHeaderValue(boost::beast::http::field::host),
                  "openbmc_project.xyz");
        EXPECT_FALSE(req->keepAlive());
        EXPECT_EQ(req->version(), 11);
        EXPECT_EQ(req->body(), "");

        called = true;
    }
    bool called = false;
};

struct ClockFake
{
    bool wascalled = false;
    std::string getDateStr()
    {
        wascalled = true;
        return "TestTime";
    }
};

TEST(http_connection, RequestPropogates)
{
    boost::asio::io_context io;
    ClockFake clock;
    TestStream stream(io);
    TestStream out(io);
    stream.connect(out);

    out.write_some(boost::asio::buffer(
        "GET / HTTP/1.1\r\nHost: openbmc_project.xyz\r\nConnection: close\r\n\r\n"));
    FakeHandler handler;
    boost::asio::steady_timer timer(io);
    std::function<std::string()> date(
        std::bind_front(&ClockFake::getDateStr, &clock));

    boost::asio::ssl::context context{boost::asio::ssl::context::tls};
    std::shared_ptr<Connection<TestStream, FakeHandler>> conn =
        std::make_shared<Connection<TestStream, FakeHandler>>(
            &handler, HttpType::HTTP, std::move(timer), date,
            boost::asio::ssl::stream<TestStream>(std::move(stream), context));
    conn->disableAuth();
    conn->start();
    io.run_for(std::chrono::seconds(1000));
    EXPECT_TRUE(handler.called);
    std::string outStr = out.str();

    auto expectHeaderPresent = [&outStr](std::string_view headerLine) {
        EXPECT_NE(outStr.find(headerLine), std::string::npos)
            << "Missing header: " << headerLine;
    };

    EXPECT_NE(outStr.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
    EXPECT_NE(outStr.find("\r\n\r\n"), std::string::npos);
    expectHeaderPresent("Access-Control-Allow-Origin: *\r\n");
    expectHeaderPresent("OData-Version: 4.0\r\n");
    expectHeaderPresent("Connection: close\r\n");
    expectHeaderPresent(
        "Strict-Transport-Security: max-age=31536000; includeSubdomains\r\n");
    expectHeaderPresent("Pragma: no-cache\r\n");
    expectHeaderPresent("Cache-Control: no-store, max-age=0\r\n");
    expectHeaderPresent("X-Content-Type-Options: nosniff\r\n");
    expectHeaderPresent("X-XSS-Protection: 0\r\n");
    expectHeaderPresent("Referrer-Policy: no-referrer\r\n");
    expectHeaderPresent("Date: TestTime\r\n");
    expectHeaderPresent("Content-Length: 0\r\n");
    EXPECT_TRUE(clock.wascalled);
}

// Records the method and body the routing layer actually received, so tests
// can prove whether a request body was buffered or discarded.
struct CapturingHandler
{
    static void handleUpgrade(
        const std::shared_ptr<Request>& /*req*/,
        const std::shared_ptr<bmcweb::AsyncResp>& /*asyncResp*/,
        boost::beast::test::stream&& /*adaptor*/)
    {
        EXPECT_FALSE(true);
    }

    void handle(const std::shared_ptr<Request>& req,
                const std::shared_ptr<bmcweb::AsyncResp>& /*asyncResp*/)
    {
        capturedMethod = req->method();
        capturedBody = std::string(req->body());
        called = true;
    }
    bool called = false;
    boost::beast::http::verb capturedMethod = boost::beast::http::verb::unknown;
    std::string capturedBody;
};

std::shared_ptr<crow::Connection<boost::beast::test::stream, CapturingHandler>>
    makeCapturingConnection(boost::asio::io_context& io,
                            boost::beast::test::stream&& stream,
                            CapturingHandler& handler,
                            std::function<std::string()>& date)
{
    boost::asio::steady_timer timer(io);
    return std::make_shared<
        crow::Connection<boost::beast::test::stream, CapturingHandler>>(
        &handler, std::move(timer), date, std::move(stream));
}

TEST(http_connection, GetRequestWithLargeBodyIsDiscardedNotBuffered)
{
    boost::asio::io_context io;
    ClockFake clock;
    boost::beast::test::stream stream(io);
    boost::beast::test::stream out(io);
    stream.connect(out);

    std::string largeBody(64UL * 1024UL, 'A');
    std::string request =
        "GET / HTTP/1.1\r\n"
        "Host: openbmc_project.xyz\r\n"
        "Connection: close\r\n"
        "Content-Length: " +
        std::to_string(largeBody.size()) + "\r\n\r\n" + largeBody;
    out.write_some(boost::asio::buffer(request));

    CapturingHandler handler;
    std::function<std::string()> date(
        std::bind_front(&ClockFake::getDateStr, &clock));
    auto conn = makeCapturingConnection(io, std::move(stream), handler, date);
    conn->start();
    io.run_for(std::chrono::seconds(1000));

    EXPECT_TRUE(handler.called);
    EXPECT_EQ(handler.capturedMethod, boost::beast::http::verb::get);
    // Body must never reach the handler - it was discarded, not buffered.
    EXPECT_TRUE(handler.capturedBody.empty());
    EXPECT_NE(out.str().find("200 OK"), std::string::npos);
}

TEST(http_connection, HeadRequestWithBodyIsDiscardedNotBuffered)
{
    boost::asio::io_context io;
    ClockFake clock;
    boost::beast::test::stream stream(io);
    boost::beast::test::stream out(io);
    stream.connect(out);

    std::string body(4096, 'B');
    std::string request =
        "HEAD / HTTP/1.1\r\n"
        "Host: openbmc_project.xyz\r\n"
        "Connection: close\r\n"
        "Content-Length: " +
        std::to_string(body.size()) + "\r\n\r\n" + body;
    out.write_some(boost::asio::buffer(request));

    CapturingHandler handler;
    std::function<std::string()> date(
        std::bind_front(&ClockFake::getDateStr, &clock));
    auto conn = makeCapturingConnection(io, std::move(stream), handler, date);
    conn->start();
    io.run_for(std::chrono::seconds(1000));

    EXPECT_TRUE(handler.called);
    EXPECT_EQ(handler.capturedMethod, boost::beast::http::verb::head);
    EXPECT_TRUE(handler.capturedBody.empty());
}

TEST(http_connection, DeleteRequestWithLargeBodyIsDiscardedNotBuffered)
{
    boost::asio::io_context io;
    ClockFake clock;
    boost::beast::test::stream stream(io);
    boost::beast::test::stream out(io);
    stream.connect(out);

    std::string largeBody(64UL * 1024UL, 'D');
    std::string request =
        "DELETE / HTTP/1.1\r\n"
        "Host: openbmc_project.xyz\r\n"
        "Connection: close\r\n"
        "Content-Length: " +
        std::to_string(largeBody.size()) + "\r\n\r\n" + largeBody;
    out.write_some(boost::asio::buffer(request));

    CapturingHandler handler;
    std::function<std::string()> date(
        std::bind_front(&ClockFake::getDateStr, &clock));
    auto conn = makeCapturingConnection(io, std::move(stream), handler, date);
    conn->start();
    io.run_for(std::chrono::seconds(1000));

    EXPECT_TRUE(handler.called);
    EXPECT_EQ(handler.capturedMethod, boost::beast::http::verb::delete_);
    // Body must never reach the handler - it was discarded, not buffered.
    EXPECT_TRUE(handler.capturedBody.empty());
    EXPECT_NE(out.str().find("200 OK"), std::string::npos);
}

TEST(http_connection, PostRequestBodyIsStillBufferedNormally)
{
    boost::asio::io_context io;
    ClockFake clock;
    boost::beast::test::stream stream(io);
    boost::beast::test::stream out(io);
    stream.connect(out);

    std::string body = "hello-world";
    std::string request =
        "POST / HTTP/1.1\r\n"
        "Host: openbmc_project.xyz\r\n"
        "Connection: close\r\n"
        "Content-Length: " +
        std::to_string(body.size()) + "\r\n\r\n" + body;
    out.write_some(boost::asio::buffer(request));

    CapturingHandler handler;
    std::function<std::string()> date(
        std::bind_front(&ClockFake::getDateStr, &clock));
    auto conn = makeCapturingConnection(io, std::move(stream), handler, date);
    conn->start();
    io.run_for(std::chrono::seconds(1000));

    EXPECT_TRUE(handler.called);
    EXPECT_EQ(handler.capturedMethod, boost::beast::http::verb::post);
    // Non-GET/HEAD methods must be unaffected by the discard logic.
    EXPECT_EQ(handler.capturedBody, body);
}

TEST(http_connection, GetRequestWithExpectContinueStillDiscardsBody)
{
    boost::asio::io_context io;
    ClockFake clock;
    boost::beast::test::stream stream(io);
    boost::beast::test::stream out(io);
    stream.connect(out);

    std::string body(8192, 'C');
    std::string request =
        "GET / HTTP/1.1\r\n"
        "Host: openbmc_project.xyz\r\n"
        "Connection: close\r\n"
        "Expect: 100-continue\r\n"
        "Content-Length: " +
        std::to_string(body.size()) + "\r\n\r\n" + body;
    out.write_some(boost::asio::buffer(request));

    CapturingHandler handler;
    std::function<std::string()> date(
        std::bind_front(&ClockFake::getDateStr, &clock));
    auto conn = makeCapturingConnection(io, std::move(stream), handler, date);
    conn->start();
    io.run_for(std::chrono::seconds(1000));

    EXPECT_TRUE(handler.called);
    EXPECT_TRUE(handler.capturedBody.empty());
    std::string outStr = out.str();
    EXPECT_NE(outStr.find("100 Continue"), std::string::npos);
    EXPECT_NE(outStr.find("200 OK"), std::string::npos);
}

} // namespace crow
