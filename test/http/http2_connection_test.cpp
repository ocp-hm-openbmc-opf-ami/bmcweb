// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#include "async_resp.hpp"
#include "http/http2_connection.hpp"
#include "http/http_request.hpp"
#include "http/http_response.hpp"
#include "http_connect_types.hpp"
#include "nghttp2_adapters.hpp"
#include "test_stream.hpp"

#include <nghttp2/nghttp2.h>
#include <sys/types.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <boost/beast/_experimental/test/stream.hpp>
#include <boost/beast/http/field.hpp>

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
namespace crow
{

namespace
{

using ::testing::Pair;
using ::testing::UnorderedElementsAre;

struct FakeHandler
{
    bool called = false;
    void handle(const std::shared_ptr<Request>& req,
                const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
    {
        called = true;
        EXPECT_EQ(req->url().buffer(), "/redfish/v1/");
        EXPECT_EQ(req->methodString(), "GET");
        EXPECT_EQ(req->getHeaderValue(boost::beast::http::field::user_agent),
                  "curl/8.5.0");
        EXPECT_EQ(req->getHeaderValue(boost::beast::http::field::accept),
                  "*/*");
        asyncResp->res.write("StringOutput");
    }
};

std::string getDateStr()
{
    return "TestTime";
}

void unpackHeaders(std::string_view dataField,
                   std::vector<std::pair<std::string, std::string>>& headers)
{
    nghttp2_hd_inflater_ex inflater;

    while (!dataField.empty())
    {
        nghttp2_nv nv;
        int inflateFlags = 0;
        const uint8_t* data = std::bit_cast<const uint8_t*>(dataField.data());
        ssize_t parsed =
            inflater.hd2(&nv, &inflateFlags, data, dataField.size(), 1);

        ASSERT_GT(parsed, 0);
        dataField.remove_prefix(static_cast<size_t>(parsed));
        if ((inflateFlags & NGHTTP2_HD_INFLATE_EMIT) > 0)
        {
            const char* namePtr = std::bit_cast<const char*>(nv.name);
            std::string key(namePtr, nv.namelen);
            const char* valPtr = std::bit_cast<const char*>(nv.value);
            std::string value(valPtr, nv.valuelen);
            headers.emplace_back(key, value);
        }
        if ((inflateFlags & NGHTTP2_HD_INFLATE_FINAL) > 0)
        {
            EXPECT_EQ(inflater.endHeaders(), 0);
            break;
        }
    }
}

TEST(http_connection, RequestPropogates)
{
    using namespace std::literals;
    boost::asio::io_context io;
    TestStream stream(io);
    TestStream out(io);
    stream.connect(out);
    // This is a binary pre-encrypted stream captured from curl for a request to
    // curl https://localhost:18080/redfish/v1/
    std::string_view toSend =
        // Hello
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        // 18 byte settings frame
        "\x00\x00\x12\x04\x00\x00\x00\x00\x00"
        // Settings
        "\x00\x03\x00\x00\x00\x64\x00\x04\x00\xa0\x00\x00\x00\x02\x00\x00\x00\x00"
        // Window update frame
        "\x00\x00\x04\x08\x00\x00\x00\x00\x00"
        // Window update
        "\x3e\x7f\x00\x01"
        // Header frame END_STREAM, END_HEADERS set
        "\x00\x00\x29\x01\x05\x00\x00\x00"
        // Header payload
        "\x01\x82\x87\x41\x8b\xa0\xe4\x1d\x13\x9d\x09\xb8\x17\x80\xf0\x3f"
        "\x04\x89\x62\xc2\xc9\x29\x91\x3b\x1d\xc2\xc7\x7a\x88\x25\xb6\x50"
        "\xc3\xcb\xb6\xb8\x3f\x53\x03\x2a\x2f\x2a"sv;

    boost::asio::write(out, boost::asio::buffer(toSend));

    FakeHandler handler;
    boost::asio::steady_timer timer(io);
    std::function<std::string()> date(getDateStr);
    boost::asio::ssl::context sslCtx(boost::asio::ssl::context::tls_server);
    auto conn = std::make_shared<HTTP2Connection<TestStream, FakeHandler>>(
        boost::asio::ssl::stream<TestStream>(std::move(stream), sslCtx),
        &handler, date, HttpType::HTTP, nullptr);
    conn->start();

    std::array<std::string_view, 9> expectedPrefix = {
        // Settings frame size 24
        "\x00\x00\x18\x04\x00\x00\x00\x00\x00"sv,
        // 4 max concurrent streams
        "\x00\x03\x00\x00\x00\x04"sv,
        // Enable push = false
<<<<<<< HEAD
        "\x00\x02\x00\x00\x00\x00"
        // Settings ACK from server to client
        "\x00\x00\x00\x04\x01\x00\x00\x00\x00"sv;
=======
        "\x00\x02\x00\x00\x00\x00"sv,
        // Max window size 1 << 20
        "\x00\x04\x00\x10\x00\x00"sv,
        // Max frame size 1 << 14
        "\x00\x05\x00\x00\x40\x00"sv,

        // Frame window update stream 0
        "\x00\x00\x04\x08\x00\x00\x00\x00\x00\x00\x0f\x00\x01"sv,

        // Settings ACK from server to client
        "\x00\x00\x00\x04\x01\x00\x00\x00\x00"sv,

        // Window update stream 1
        "\x00\x00\x04\x08\x00\x00\x00\x00\x01\x00\x07\x00\x01"sv,
    };
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8

    std::string_view expectedPostfix =
        // Data Frame, Length 12, Stream 1, End Stream flag set
        "\x00\x00\x0c\x00\x01\x00\x00\x00\x01"
        // The body expected
        "StringOutput"sv;

    std::string outData;
    auto runUntilSize = [&io, &out, &outData](size_t minSize) {
        for (size_t i = 0; outData.size() < minSize && i < 1000; ++i)
        {
            ASSERT_GT(io.run_one(), 0U);
            outData = out.str();
        }
        ASSERT_GE(outData.size(), minSize);
    };

<<<<<<< HEAD
    // Wait until we have enough bytes for connection preamble plus one frame
    // header, then parse the HPACK block length from the HEADERS frame.
    runUntilSize(expectedPrefix.size() + 9U);
=======
    size_t expectedPrefixSize = 0;
    for (const auto prefix : expectedPrefix)
    {
        expectedPrefixSize += prefix.size();
    }

    // Wait until we have enough bytes for connection preamble plus one frame
    // header, then parse the HPACK block length from the HEADERS frame.
    runUntilSize(expectedPrefixSize + 9U);
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8

    std::string_view outStr(outData);
    EXPECT_TRUE(handler.called);

    // check the stream output against expected
<<<<<<< HEAD
    EXPECT_EQ(outStr.substr(0, expectedPrefix.size()), expectedPrefix);
    outStr.remove_prefix(expectedPrefix.size());
=======
    for (const auto prefix : expectedPrefix)
    {
        EXPECT_EQ(outStr.substr(0, prefix.size()), prefix);
        outStr.remove_prefix(prefix.size());
    }
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8

    ASSERT_GE(outStr.size(), 9U);
    uint32_t headerSize =
        (static_cast<uint32_t>(static_cast<uint8_t>(outStr[0])) << 16U) |
        (static_cast<uint32_t>(static_cast<uint8_t>(outStr[1])) << 8U) |
        static_cast<uint32_t>(static_cast<uint8_t>(outStr[2]));

    EXPECT_EQ(static_cast<uint8_t>(outStr[3]), NGHTTP2_HEADERS);
    EXPECT_EQ(static_cast<uint8_t>(outStr[4]), NGHTTP2_FLAG_END_HEADERS);
    EXPECT_EQ(static_cast<uint8_t>(outStr[5]), 0);
    EXPECT_EQ(static_cast<uint8_t>(outStr[6]), 0);
    EXPECT_EQ(static_cast<uint8_t>(outStr[7]), 0);
    EXPECT_EQ(static_cast<uint8_t>(outStr[8]), 1);

    size_t fullResponseSize =
<<<<<<< HEAD
        expectedPrefix.size() + 9U + static_cast<size_t>(headerSize) +
        expectedPostfix.size();
    runUntilSize(fullResponseSize);
    outStr = outData;
    outStr.remove_prefix(expectedPrefix.size() + 9U);
=======
        expectedPrefixSize + 9U + static_cast<size_t>(headerSize) +
        expectedPostfix.size();
    runUntilSize(fullResponseSize);
    outStr = outData;
    outStr.remove_prefix(expectedPrefixSize + 9U);
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
    ASSERT_GE(outStr.size(), headerSize + expectedPostfix.size());

    std::vector<std::pair<std::string, std::string>> headers;
    unpackHeaders(outStr.substr(0, static_cast<size_t>(headerSize)), headers);
    outStr.remove_prefix(headerSize);

    EXPECT_THAT(
        headers,
        UnorderedElementsAre(
            Pair(":status", "200"), Pair("content-length", "12"),
            Pair("strict-transport-security",
                 "max-age=31536000; includeSubdomains"),
            Pair("cache-control", "no-store, max-age=0"),
            Pair("x-content-type-options", "nosniff"),
            Pair("x-xss-protection", "0"),
            Pair("referrer-policy", "no-referrer"), Pair("pragma", "no-cache"),
            Pair("date", "TestTime"), Pair("access-control-allow-origin", "*"),
            Pair("odata-version", "4.0")));

    EXPECT_EQ(outStr, expectedPostfix);
}

} // namespace
} // namespace crow
