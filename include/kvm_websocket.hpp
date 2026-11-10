// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once
#include "app.hpp"
#include "io_context_singleton.hpp"
#include "logging.hpp"
#include "system_utils.hpp"
#include "websocket.hpp"

#include <sys/types.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core/flat_static_buffer.hpp>
#include <boost/container/flat_map.hpp>
#include <registries/privilege_registry.hpp>

#include <cstddef>
#include <memory>
#include <string>

namespace crow
{
namespace obmc_kvm
{

std::vector<std::string> csrfTokenlist;

using PropertyValue = std::variant<uint8_t, uint16_t, std::string,
                                   std::vector<std::string>, bool>;

using KvmSessionInfoEntry = std::tuple<uint8_t, std::string, std::string,
                                       uint8_t, uint8_t, uint8_t, std::string>;
using KvmSessionInfoType = std::vector<KvmSessionInfoEntry>;

// Retrieve port from D-Bus for the given KVM service (start_2dipkvm or
// start_2dipkvm1)
uint16_t getPortNumberFromDBus(const std::string& serviceName = "start_2dipkvm")
{
    PropertyValue property;
    uint16_t portNumber = 5900; // Default port number
    try
    {
        // Create a D-Bus connection
        auto bus = sdbusplus::bus::new_default_system();

        std::string objectPath =
            "/xyz/openbmc_project/control/service/" + serviceName;

        // Prepare the D-Bus method call
        auto method = bus.new_method_call(
            "xyz.openbmc_project.Control.Service.Manager", objectPath.c_str(),
            "org.freedesktop.DBus.Properties", "Get");

        // Append interface and property name to the method call
        method.append("xyz.openbmc_project.Control.Service.SocketAttributes",
                      "Port");

        auto reply = bus.call(method);

        reply.read(property);

        if (auto val = std::get_if<uint16_t>(&property))
        {
            portNumber = *val;
        }
        else
        {
            std::cerr << "Property is not of type uint16_t" << std::endl;
        }
    }
    catch (const std::exception& e)
    {
        std::cerr << "Error retrieving port number from D-Bus: " << e.what()
                  << std::endl;
    }

    return portNumber;
}

uint16_t getActiveKVMSessionsFromDBus()
{
    KvmSessionInfoType sessionCounts;
    try
    {
        auto bus = sdbusplus::bus::new_default_system();

        // Prepare the D-Bus method call
        auto method =
            bus.new_method_call("xyz.openbmc_project.SessionManager",
                                "/xyz/openbmc_project/SessionManager",
                                "org.freedesktop.DBus.Properties", "Get");

        // Append interface and property name to the method call
        method.append("xyz.openbmc_project.SessionManager.Kvm",
                      "KvmSessionInfo");

        auto reply = bus.call(method);

        std::variant<KvmSessionInfoType> result;
        reply.read(result);

        sessionCounts = std::get<KvmSessionInfoType>(result);
    }
    catch (const std::exception& e)
    {
        std::cerr << "Error retrieving Active KVM sessions from D-Bus: "
                  << e.what() << std::endl;
    }
    return static_cast<uint16_t>(sessionCounts.size());
}

class KvmSession : public std::enable_shared_from_this<KvmSession>
{
  public:
    // serviceName determines the D-Bus path for port lookup and enables
    // independent timeout per node
    explicit KvmSession(crow::websocket::Connection& connIn,
                        const std::string& serviceName = "start_2dipkvm") :
        conn(connIn), hostSocket(getIoContext()), timeoutTimer(getIoContext()),
        timeoutInSeconds(
            persistent_data::SessionStore::getInstance().getTimeoutInSeconds())
    {
        uint16_t port = getPortNumberFromDBus(serviceName);
        boost::asio::ip::tcp::endpoint endpoint(
            boost::asio::ip::make_address("127.0.0.1"), port);
        hostSocket.async_connect(
            endpoint, [this, &connIn](const boost::system::error_code& ec) {
                if (ec)
                {
                    BMCWEB_LOG_ERROR(
                        "conn:{}, Couldn't connect to KVM socket port: {}",
                        logPtr(&conn), ec);
                    if (ec != boost::asio::error::operation_aborted)
                    {
                        connIn.close("Error in connecting to KVM port");
                    }
                    return;
                }

                doRead();
            });
        startTimeoutTimer(); // Invoke the timer function when the KVM WebSocket
                             // is opened.
    }

    void onMessage(const std::string& data)
    {
        if (data.length() > inputBuffer.capacity())
        {
            BMCWEB_LOG_ERROR("conn:{}, Buffer overrun when writing {} bytes",
                             logPtr(&conn), data.length());
            conn.close("Buffer overrun");
            return;
        }

        BMCWEB_LOG_DEBUG("conn:{}, Read {} bytes from websocket", logPtr(&conn),
                         data.size());
        size_t copied = boost::asio::buffer_copy(
            inputBuffer.prepare(data.size()), boost::asio::buffer(data));
        BMCWEB_LOG_DEBUG("conn:{}, Committing {} bytes from websocket",
                         logPtr(&conn), copied);
        inputBuffer.commit(copied);

        BMCWEB_LOG_DEBUG("conn:{}, inputbuffer size {}", logPtr(&conn),
                         inputBuffer.size());
        doWrite();
        lastActivityTime = std::chrono::steady_clock::now();
    }

    ~KvmSession()
    {
        stopTimeoutTimer();
    }

  protected:
    void doRead()
    {
        std::size_t bytes = outputBuffer.capacity() - outputBuffer.size();
        BMCWEB_LOG_DEBUG("conn:{}, Reading {} from kvm socket", logPtr(&conn),
                         bytes);
        hostSocket.async_read_some(
            outputBuffer.prepare(outputBuffer.capacity() - outputBuffer.size()),
            [this, weak(weak_from_this())](const boost::system::error_code& ec,
                                           std::size_t bytesRead) {
                auto self = weak.lock();
                if (self == nullptr)
                {
                    return;
                }
                BMCWEB_LOG_DEBUG("conn:{}, read done.  Read {} bytes",
                                 logPtr(&conn), bytesRead);
                if (ec)
                {
                    BMCWEB_LOG_ERROR(
                        "conn:{}, Couldn't read from KVM socket port: {}",
                        logPtr(&conn), ec);
                    if (ec != boost::asio::error::operation_aborted)
                    {
                        conn.close("Error in connecting to KVM port");
                    }
                    return;
                }

                outputBuffer.commit(bytesRead);
                std::string_view payload(
                    static_cast<const char*>(outputBuffer.data().data()),
                    bytesRead);
                BMCWEB_LOG_DEBUG("conn:{}, Sending payload size {}",
                                 logPtr(&conn), payload.size());
                conn.sendBinary(payload);
                outputBuffer.consume(bytesRead);

                // closing KVM when web session deleted
                if (!conn.session->kvmConnections)
                {
                    closeWebSocket();
                }
                doRead();
            });
    }

    void doWrite()
    {
        if (doingWrite)
        {
            BMCWEB_LOG_DEBUG("conn:{}, Already writing.  Bailing out",
                             logPtr(&conn));
            return;
        }
        if (inputBuffer.size() == 0)
        {
            BMCWEB_LOG_DEBUG("conn:{}, inputBuffer empty.  Bailing out",
                             logPtr(&conn));
            return;
        }

        doingWrite = true;
        hostSocket.async_write_some(
            inputBuffer.data(),
            [this, weak(weak_from_this())](const boost::system::error_code& ec,
                                           std::size_t bytesWritten) {
                auto self = weak.lock();
                if (self == nullptr)
                {
                    return;
                }
                BMCWEB_LOG_DEBUG("conn:{}, Wrote {}bytes", logPtr(&conn),
                                 bytesWritten);
                doingWrite = false;
                inputBuffer.consume(bytesWritten);

                if (ec == boost::asio::error::eof)
                {
                    conn.close("KVM socket port closed");
                    return;
                }
                if (ec)
                {
                    BMCWEB_LOG_ERROR("conn:{}, Error in KVM socket write {}",
                                     logPtr(&conn), ec);
                    if (ec != boost::asio::error::operation_aborted)
                    {
                        conn.close("Error in reading to host port");
                    }
                    return;
                }

                persistent_data::SessionStore::getInstance()
                    .updatelastSessionTime();
                doWrite();
            });
    }

    void startTimeoutTimer()
    {
        lastActivityTime = std::chrono::steady_clock::now();
        scheduleTimeoutCheck();
    }

    void scheduleTimeoutCheck()
    {
        timeoutTimer.expires_after(std::chrono::seconds(1));
        timeoutTimer.async_wait([this, weak(weak_from_this())](
                                    const boost::system::error_code& ec) {
            auto self = weak.lock();
            if (self == nullptr || ec)
            {
                return;
            }
            int64_t timeoutValue = persistent_data::SessionStore::getInstance()
                                       .getTimeoutInSeconds();
            timeoutInSeconds = std::chrono::seconds(timeoutValue);
            applySessionTimeouts();
            scheduleTimeoutCheck();
        });
    }

    void stopTimeoutTimer()
    {
        timeoutTimer.cancel();
    }

    void applySessionTimeouts()
    {
        auto timeNow = std::chrono::steady_clock::now();
        int64_t timeoutValue =
            persistent_data::SessionStore::getInstance().getTimeoutInSeconds();
        timeoutInSeconds = std::chrono::seconds(timeoutValue);
        if (timeNow - lastActivityTime.load() >=
            timeoutInSeconds) // This condition checks if the time elapsed since
                              // the last activity in the KVM session is greater
                              // than or equal to the configured timeout. If
                              // true, it means that the session has been
                              // inactive for the specified timeout duration.
        {
            closeWebSocket();
        }
    }

    void closeWebSocket()
    {
        boost::asio::post(getIoContext(),
                          [this]() { conn.close("Session timeout"); });
    }

    crow::websocket::Connection& conn;
    boost::asio::ip::tcp::socket hostSocket;
    boost::beast::flat_static_buffer<1024UL * 50UL> outputBuffer;
    boost::beast::flat_static_buffer<1024UL> inputBuffer;
    bool doingWrite{false};
    boost::asio::steady_timer timeoutTimer;
    std::atomic<std::chrono::time_point<std::chrono::steady_clock>>
        lastActivityTime;
    std::chrono::seconds timeoutInSeconds;
};

using SessionMap = boost::container::flat_map<crow::websocket::Connection*,
                                              std::shared_ptr<KvmSession>>;
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
static SessionMap sessions;

inline void requestRoutes(App& app)
{
    const uint maxSessions = redfish::system_utils::isDualHostEnabled() ? 4 : 2;
    sessions.reserve(maxSessions);

    BMCWEB_ROUTE(app, "/kvm/0/")
        .websocket()
        .privileges(redfish::privileges::privilegeSetConfigureManager)
        .onopen([maxSessions](crow::websocket::Connection& conn) {
            BMCWEB_LOG_DEBUG("Connection {} opened", logPtr(&conn));

            sessions[&conn] = std::make_shared<KvmSession>(conn);
            conn.session->kvmConnections++;

            if (!redfish::system_utils::isDualHostEnabled())
            {
                if (conn.session->cookieAuth == 1)
                {
                    auto it =
                        std::find(csrfTokenlist.begin(), csrfTokenlist.end(),
                                  conn.session->csrfToken);
                    if (it != csrfTokenlist.end())
                    {
                        csrfTokenlist.push_back(conn.session->csrfToken);
                        conn.close(
                            "Already a session is running in this browser");
                        return;
                    }
                    else
                    {
                        csrfTokenlist.push_back(conn.session->csrfToken);
                    }
                }
            }
            if (getActiveKVMSessionsFromDBus() >= maxSessions)
            {
                conn.close("Max sessions are already connected");
                return;
            }
        })
        .onclose([](crow::websocket::Connection& conn, const std::string&) {
            if (!redfish::system_utils::isDualHostEnabled())
            {
                if (conn.session->cookieAuth == 1)
                {
                    auto it =
                        std::find(csrfTokenlist.rbegin(), csrfTokenlist.rend(),
                                  conn.session->csrfToken);
                    if (it != csrfTokenlist.rend())
                    {
                        csrfTokenlist.erase(std::next(it).base());
                    }
                }
            }
            sessions.erase(&conn);
            conn.session->kvmConnections--;
        })
        .onmessage([](crow::websocket::Connection& conn,
                      const std::string& data, bool) {
            if (sessions[&conn])
            {
                sessions[&conn]->onMessage(data);
            }
        });

    if (redfish::system_utils::isDualHostEnabled())
    {
        BMCWEB_ROUTE(app, "/kvm/1")
            .websocket()
            .privileges(redfish::privileges::privilegeSetConfigureManager)
            .onopen([maxSessions](crow::websocket::Connection& conn) {
                BMCWEB_LOG_DEBUG("Connection {} opened", logPtr(&conn));

                // Use start_2dipkvm1 service for KVM/1 node with independent
                // timeout
                sessions[&conn] =
                    std::make_shared<KvmSession>(conn, "start_2dipkvm1");
                conn.session->kvmConnections++;

                if (getActiveKVMSessionsFromDBus() >= maxSessions)
                {
                    conn.close("Max sessions are already connected");
                    return;
                }
            })
            .onclose([](crow::websocket::Connection& conn, const std::string&) {
                sessions.erase(&conn);
                conn.session->kvmConnections--;
            })
            .onmessage([](crow::websocket::Connection& conn,
                          const std::string& data, bool) {
                if (sessions[&conn])
                {
                    sessions[&conn]->onMessage(data);
                }
            });
    }
}

} // namespace obmc_kvm
} // namespace crow
