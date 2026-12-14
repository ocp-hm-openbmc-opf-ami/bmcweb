// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once

#include "app.hpp"
#include "async_resp.hpp"
#include "cookies.hpp"
#include "error_messages.hpp"
#include "http_request.hpp"
#include "http_response.hpp"
#include "logging.hpp"
#include "pam_authenticate.hpp"
#include "sessions.hpp"
#include "user_info_utils.hpp"
#include "utils/ip_utils.hpp"
#include "utils/log_utils.hpp"
#include "webassets.hpp"

#include <security/_pam_types.h>

#include <boost/beast/http/fields.hpp>
#include <boost/beast/http/status.hpp>
#include <boost/beast/http/verb.hpp>
#include <boost/container/flat_set.hpp>
#include <nlohmann/json.hpp>
#include <sdbusplus/asio/property.hpp>

#include <memory>
#include <optional>
#include <regex>
#include <string>
#include <string_view>
#include <variant>

namespace crow
{

namespace login_routes
{

inline void handleLogin(const crow::Request& req,
                        const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    // This object needs to be declared at this scope so the strings
    // within it are not destroyed before we can use them
    nlohmann::json loginCredentials;
    if (parseRequestAsJson(req, loginCredentials) != JsonParseResult::Success)
    {
        asyncResp->res.result(boost::beast::http::status::bad_request);
        return;
    }

    const nlohmann::json::object_t* obj =
        loginCredentials.get_ptr<const nlohmann::json::object_t*>();
    if (obj == nullptr)
    {
        BMCWEB_LOG_DEBUG("Received json was not an object");
        asyncResp->res.result(boost::beast::http::status::bad_request);
        return;
    }

    std::string username;
    std::string password;

    // Support legacy {"data": ["username", "password"]} format used by WebUI
    auto dataIt = obj->find("data");
    if (dataIt != obj->end())
    {
        const nlohmann::json::array_t* arr =
            dataIt->second.get_ptr<const nlohmann::json::array_t*>();
        if (arr != nullptr && arr->size() == 2)
        {
            const std::string* u = (*arr)[0].get_ptr<const std::string*>();
            const std::string* p = (*arr)[1].get_ptr<const std::string*>();
            if (u != nullptr && p != nullptr)
            {
                username = *u;
                password = *p;
            }
        }
    }

    // Support standard {"username": ..., "password": ...} format
    if (username.empty())
    {
        auto userIt = obj->find("username");
        if (userIt == obj->end())
        {
            BMCWEB_LOG_DEBUG("Couldn't interpret username");
            asyncResp->res.result(boost::beast::http::status::bad_request);
            return;
        }
        const std::string* userStr =
            userIt->second.get_ptr<const std::string*>();
        if (userStr == nullptr)
        {
            BMCWEB_LOG_DEBUG("Couldn't interpret username");
            asyncResp->res.result(boost::beast::http::status::bad_request);
            return;
        }
        auto passIt = obj->find("password");
        if (passIt == obj->end())
        {
            BMCWEB_LOG_DEBUG("Couldn't interpret password");
            asyncResp->res.result(boost::beast::http::status::bad_request);
            return;
        }
        const std::string* passStr =
            passIt->second.get_ptr<const std::string*>();
        if (passStr == nullptr)
        {
            BMCWEB_LOG_DEBUG("Couldn't interpret password");
            asyncResp->res.result(boost::beast::http::status::bad_request);
            return;
        }
        username = *userStr;
        password = *passStr;
    }

    if (username.empty())
    {
        BMCWEB_LOG_DEBUG("Couldn't interpret username");
        asyncResp->res.result(boost::beast::http::status::bad_request);
        return;
    }

    // Reject usernames with characters outside the allowed set
    const std::regex usernameRegex("^[a-zA-Z0-9_]+$");
    if (!std::regex_match(username.begin(), username.end(), usernameRegex))
    {
        BMCWEB_LOG_ERROR("Username contains invalid special characters");
        asyncResp->res.result(boost::beast::http::status::unauthorized);
        return;
    }

    int pamrc =
        pamAuthenticateUser(username, password, std::nullopt, req.ipAddress);
    bool isConfigureSelfOnly = pamrc == PAM_NEW_AUTHTOK_REQD;
    if (pamrc == PAM_MAXTRIES)
    {
        asyncResp->res.result(boost::beast::http::status::locked);
    }
    else if ((pamrc != PAM_SUCCESS) && !isConfigureSelfOnly)
    {
        asyncResp->res.result(boost::beast::http::status::unauthorized);
    }
    else
    {
        auto session =
            persistent_data::SessionStore::getInstance().generateUserSession(
                username, req.ipAddress, std::nullopt,
                persistent_data::SessionType::Session, isConfigureSelfOnly,
                "WebUI");

        bool maxSessionReached =
            persistent_data::SessionStore::getInstance().getWebSessionReached();
        if (session == nullptr)
        {
            if (maxSessionReached)
            {
                redfish::messages::sessionLimitExceeded(asyncResp->res);
            }
            else
            {
                asyncResp->res.result(
                    boost::beast::http::status::internal_server_error);
            }
            return;
        }

        std::string ipAddr = redfish::ip_util::stripIPv6ZoneId(
            redfish::ip_util::extractIPv4FromMappedIPv6(req.serverIPAddress));

        std::string reqIPAddr =
            redfish::ip_util::extractIPv4FromMappedIPv6(req.ipAddress);

        std::string user(username);
        user_info_utils::getUserInfo(
            user, ipAddr,
            [asyncResp, session, user, ipAddr,
             reqIPAddr](const user_info_utils::UserInfoData& info) {
                if (session->userRole.empty())
                {
<<<<<<< HEAD:include/login_routes.hpp
                    redfish::messages::sessionLimitExceeded(asyncResp->res);
                }
                else
                {
                    asyncResp->res.result(
                        boost::beast::http::status::internal_server_error);
                }
                return;
            }

            std::string ipAddr = redfish::ip_util::stripIPv6ZoneId(
                redfish::ip_util::extractIPv4FromMappedIPv6(
                    req.serverIPAddress));

            std::string reqIPAddr =
                redfish::ip_util::extractIPv4FromMappedIPv6(req.ipAddress);

            // Fetch user info asynchronously from D-Bus
            std::string user(username);
            user_info_utils::getUserInfo(
                user, ipAddr,
                [asyncResp, session, user, ipAddr,
                 reqIPAddr](const user_info_utils::UserInfoData& info) {
                    if (session->userRole.empty())
=======
                    if (info.userPrivilege.empty())
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8:features/webui_login/login_routes.hpp
                    {
                        redfish::messages::insufficientPrivilege(
                            asyncResp->res);
                        return;
                    }
                    session->userRole = info.userPrivilege;
                    BMCWEB_LOG_ERROR("Fetched userRole: {}", session->userRole);
                }

                bmcweb::setSessionCookies(asyncResp->res, *session);
                asyncResp->res.jsonValue["token"] = session->sessionToken;

                int userId = session->userId;
                uint8_t sessionId = 0;
                uint8_t sessionType = 1;

                std::unordered_map<std::string, uint8_t> roleToPriv = {
                    {"Callback", 1},
                    {"priv-user", 2},
                    {"priv-operator", 3},
                    {"OEM Proprietary", 5}};
                uint8_t priv = roleToPriv.contains(session->userRole)
                                   ? roleToPriv[session->userRole]
                                   : 4;

                crow::connections::systemBus->async_method_call(
                    [asyncResp, session, user, info, reqIPAddr](
                        const boost::system::error_code& ec1, bool result) {
                        if (ec1)
                        {
                            BMCWEB_LOG_ERROR("SessionRegister failed: {}",
                                             ec1.message());
                            return;
                        }
                        if (!result)
                        {
                            BMCWEB_LOG_DEBUG("SessionRegister failed: {}",
                                             result);
                            return;
                        }

                        sdbusplus::asio::getProperty<std::vector<
                            std::tuple<uint8_t, std::string, std::string,
                                       uint8_t, uint8_t, uint8_t>>>(
                            *crow::connections::systemBus,
                            "xyz.openbmc_project.SessionManager",
                            "/xyz/openbmc_project/SessionManager/web",
                            "xyz.openbmc_project.SessionManager.WebSessionInfo",
                            "WebSessionInfo",
                            [asyncResp, session, user, info, reqIPAddr](
                                const boost::system::error_code& ec2,
                                const std::vector<std::tuple<
                                    uint8_t, std::string, std::string, uint8_t,
                                    uint8_t, uint8_t>>& sessionArray) {
                                if (ec2)
                                {
                                    BMCWEB_LOG_ERROR(
                                        "Failed to fetch WebSessionInfo: {}",
                                        ec2.message());
                                    return;
                                }

                                if (!sessionArray.empty())
                                {
                                    const auto& lastSession =
                                        sessionArray.back();
                                    uint8_t sid = std::get<0>(lastSession);
                                    persistent_data::sessionMap
                                        [session->uniqueId] = sid;
                                    asyncResp->res.jsonValue["Session_ID"] =
                                        "session_" + std::to_string(sid);
                                }
                                else
                                {
                                    BMCWEB_LOG_ERROR(
                                        "No active session found!");
                                }

                                asyncResp->res.jsonValue["RoleId"] =
                                    info.roleId;
                                asyncResp->res.jsonValue["RemoteUser"] =
                                    info.remoteUser;
                                asyncResp->res.jsonValue["UserType"] =
                                    info.userType;

<<<<<<< HEAD:include/login_routes.hpp
                    std::unordered_map<std::string, uint8_t> roleToPriv = {
                        {"Callback", 1},
                        {"priv-user", 2},
                        {"priv-operator", 3},
                        {"OEM Proprietary", 5}};
                    uint8_t priv = roleToPriv.contains(session->userRole)
                                       ? roleToPriv[session->userRole]
                                       : 4;

                    crow::connections::systemBus->async_method_call(
                        [asyncResp, session, user, info, reqIPAddr](
                            const boost::system::error_code& ec1, bool result) {
                            if (ec1)
                            {
                                BMCWEB_LOG_ERROR("SessionRegister failed: {}",
                                                 ec1.message());
                                return;
                            }
                            if (!result)
                            {
                                BMCWEB_LOG_DEBUG("SessionRegister failed: {}",
                                                 result);
                                return;
                            }

                            // Get session ID
                            sdbusplus::asio::getProperty<std::vector<
                                std::tuple<uint8_t, std::string, std::string,
                                           uint8_t, uint8_t, uint8_t>>>(
                                *crow::connections::systemBus,
                                "xyz.openbmc_project.SessionManager",
                                "/xyz/openbmc_project/SessionManager/web",
                                "xyz.openbmc_project.SessionManager.WebSessionInfo",
                                "WebSessionInfo",
                                [asyncResp, session, user, info, reqIPAddr](
                                    const boost::system::error_code& ec2,
                                    const std::vector<std::tuple<
                                        uint8_t, std::string, std::string,
                                        uint8_t, uint8_t, uint8_t>>&
                                        sessionArray) {
                                    if (ec2)
                                    {
                                        BMCWEB_LOG_ERROR(
                                            "Failed to fetch WebSessionInfo: {}",
                                            ec2.message());
                                        return;
                                    }

                                    if (!sessionArray.empty())
                                    {
                                        const auto& lastSession =
                                            sessionArray.back();
                                        uint8_t sid = std::get<0>(lastSession);
                                        persistent_data::sessionMap
                                            [session->uniqueId] = sid;
                                        asyncResp->res.jsonValue["Session_ID"] =
                                            "session_" + std::to_string(sid);
                                    }
                                    else
                                    {
                                        BMCWEB_LOG_ERROR(
                                            "No active session found!");
                                    }

                                    asyncResp->res.jsonValue["RoleId"] =
                                        info.roleId;
                                    asyncResp->res.jsonValue["RemoteUser"] =
                                        info.remoteUser;
                                    asyncResp->res.jsonValue["UserType"] =
                                        info.userType;

#if defined(ONETREE_2FA) && defined(ONETREE_RTP)
                                    dbus::utility::getProperty<bool>(
                                        "xyz.openbmc_project.User.Manager",
                                        "/xyz/openbmc_project/user/" + user,
                                        "xyz.openbmc_project.User.Attributes",
                                        "TwoFacEnableStatus",
                                        [asyncResp, user, reqIPAddr](
                                            const boost::system::error_code&
                                                ec3,
                                            bool ServiceEnabled) {
                                            if (ec3)
                                            {
                                                return;
                                            }
                                            asyncResp->res.jsonValue
                                                ["TwoFacEnableStatus"] =
                                                ServiceEnabled;

                                            // 2FA-enabled users are logged
                                            // after OTP verification instead
                                            if (!ServiceEnabled)
                                            {
                                                redfish::createEventLogEntry(
                                                    "AmiOneTree.1.0.HttpsLogin," +
                                                    user + "," + reqIPAddr);
                                            }
                                        });
#else
                                    redfish::createEventLogEntry(
                                        "AmiOneTree.1.0.HttpsLogin," + user +
                                        "," + reqIPAddr);
#endif
                                });
                        },
                        "xyz.openbmc_project.SessionManager",
                        "/xyz/openbmc_project/SessionManager/web",
                        "xyz.openbmc_project.SessionManager.WebSessionInfo",
                        "WebSessionRegister", sessionId, session->clientIp,
                        session->username, sessionType, priv,
                        static_cast<uint8_t>(userId));
                });
        }
    }
    else
    {
        BMCWEB_LOG_DEBUG("Couldn't interpret password");
        asyncResp->res.result(boost::beast::http::status::bad_request);
=======
#if defined(ONETREE_2FA) && defined(ONETREE_RTP)
                                dbus::utility::getProperty<bool>(
                                    "xyz.openbmc_project.User.Manager",
                                    "/xyz/openbmc_project/user/" + user,
                                    "xyz.openbmc_project.User.Attributes",
                                    "TwoFacEnableStatus",
                                    [asyncResp, user, reqIPAddr](
                                        const boost::system::error_code& ec3,
                                        bool ServiceEnabled) {
                                        if (ec3)
                                        {
                                            return;
                                        }
                                        asyncResp->res
                                            .jsonValue["TwoFacEnableStatus"] =
                                            ServiceEnabled;
                                        // 2FA-enabled users are logged
                                        // after OTP verification instead
                                        if (!ServiceEnabled)
                                        {
                                            redfish::createEventLogEntry(
                                                "AmiOneTree.1.0.HttpsLogin," +
                                                user + "," + reqIPAddr);
                                        }
                                    });
#else
                                redfish::createEventLogEntry(
                                    "AmiOneTree.1.0.HttpsLogin," + user + "," +
                                    reqIPAddr);
#endif
                            });
                    },
                    "xyz.openbmc_project.SessionManager",
                    "/xyz/openbmc_project/SessionManager/web",
                    "xyz.openbmc_project.SessionManager.WebSessionInfo",
                    "WebSessionRegister", sessionId, session->clientIp,
                    session->username, sessionType, priv,
                    static_cast<uint8_t>(userId));
            });
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8:features/webui_login/login_routes.hpp
    }
}

inline void handleLogout(const crow::Request& req,
                         const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    const auto& session = req.session;
    std::string reqIPAddr =
        redfish::ip_util::extractIPv4FromMappedIPv6(req.ipAddress);

    std::string reqIPAddr =
        redfish::ip_util::extractIPv4FromMappedIPv6(req.ipAddress);

    if (session != nullptr)
    {
        asyncResp->res.jsonValue["data"] =
            "User '" + session->username + "' logged out";
        asyncResp->res.jsonValue["message"] = "200 OK";
        asyncResp->res.jsonValue["status"] = "ok";

        std::string uniqueId = session->uniqueId;
        uint8_t sessionType = 1;
        uint8_t expiryreason = 1;
        auto it = persistent_data::sessionMap.find(uniqueId);

        if (it != persistent_data::sessionMap.end())
        {
            uint8_t sessionId = it->second;

            crow::connections::systemBus->async_method_call(
                [asyncResp, session,
                 it](const boost::system::error_code ec, bool success) {
                    if (ec)
                    {
                        BMCWEB_LOG_ERROR("handleLogout D-Bus call failed: {}",
                                         ec.message());
                        redfish::messages::internalError(asyncResp->res);
                        return;
                    }
                    if (!success)
                    {
                        BMCWEB_LOG_ERROR(
                            "handleLogout: SessionUnregister returned false");
                        redfish::messages::internalError(asyncResp->res);
                        return;
                    }
                    BMCWEB_LOG_INFO("SessionUnregister succeeded");
                    persistent_data::sessionMap.erase(it);
                    bmcweb::clearSessionCookies(asyncResp->res);
                    persistent_data::SessionStore::getInstance().removeSession(
                        session);
                },
                "xyz.openbmc_project.SessionManager",
                "/xyz/openbmc_project/SessionManager/web",
                "xyz.openbmc_project.SessionManager.WebSessionInfo",
                "WebSessionUnregister", sessionId, sessionType, expiryreason);
        }
        redfish::createEventLogEntry("AmiOneTree.1.0.HttpsLogout," +
                                     session->username + "," + reqIPAddr);
    }
}

void generateOTP(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                 const std::string& username)
{
    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code& ec, bool response) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG("DBUS response error {}", ec);
                return;
            }
            if (!response)
            {
                asyncResp->res.jsonValue["error"] =
                    "Failed to generate OTP code";
                asyncResp->res.result(boost::beast::http::status::bad_request);
            }
        },
        "xyz.openbmc_project.User.Manager", "/xyz/openbmc_project/user",
        "xyz.openbmc_project.User.Manager", "OTPGeneration", username);
}

void checkSMTPMailId(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                     std::string username, bool smtpDisabled = false)
{
    dbus::utility::getProperty<std::string>(
        "xyz.openbmc_project.User.Manager",
        "/xyz/openbmc_project/user/" + username,
        "xyz.openbmc_project.User.Attributes", "SMTPMailID",
        [asyncResp, username, smtpDisabled](const boost::system::error_code& ec,
                                            const std::string& SMTPMailId) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG("DBUS response error {}", ec);
                return;
            }
            if (SMTPMailId.empty() && smtpDisabled)
            {
                asyncResp->res.jsonValue["error"] =
                    "The user does not have an SMTP mail ID and SMTP server configured";
                asyncResp->res.result(boost::beast::http::status::bad_request);
                return;
            }
            else if (SMTPMailId.empty() && !smtpDisabled)
            {
                asyncResp->res.jsonValue["error"] =
                    "SMTP Mail ID is not configured for user";
                asyncResp->res.result(boost::beast::http::status::bad_request);
                return;
            }
            else if (!SMTPMailId.empty() && smtpDisabled)
            {
                asyncResp->res.jsonValue["error"] =
                    "SMTP Server is not configured";
                asyncResp->res.result(boost::beast::http::status::bad_request);
                return;
            }
            generateOTP(asyncResp, username);
        });
}

inline void handleGenerateOTP(
    const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    std::string_view contentType = req.getHeaderValue("content-type");
    std::string username;
    nlohmann::json loginCredentials;

    if (contentType.starts_with("application/json"))
    {
        loginCredentials = nlohmann::json::parse(req.body(), nullptr, false);
        if (loginCredentials.is_discarded())
        {
            BMCWEB_LOG_DEBUG("Bad json in request");
            asyncResp->res.result(boost::beast::http::status::bad_request);
            return;
        }
        nlohmann::json::iterator userIt = loginCredentials.find("username");

        if (userIt != loginCredentials.end())
        {
            const std::string* userStr = userIt->get_ptr<const std::string*>();

            if (userStr != nullptr)
            {
                username = *userStr;
            }
        }
    }
    else
    {
        // check if auth was provided as a headers
        username = req.getHeaderValue("username");
    }

    if (!username.empty())
    {
        sdbusplus::message::object_path path("/xyz/openbmc_project/user");
        dbus::utility::getManagedObjects(
            "xyz.openbmc_project.User.Manager", path,
            [asyncResp, username,
             &req](const boost::system::error_code& ec,
                   const dbus::utility::ManagedObjectType& users) {
                if (ec)
                {
                    BMCWEB_LOG_DEBUG("DBUS response error {}", ec);
                    return;
                }
                const auto userIt = std::ranges::find_if(
                    users,
                    [username](
                        const std::pair<sdbusplus::message::object_path,
                                        dbus::utility::DBusInterfacesMap>&
                            user) {
                        return username == user.first.filename();
                    });
                if (userIt == users.end())
                {
                    std::ostringstream oss;
                    oss << "Username " << username << " Not Found";
                    asyncResp->res.jsonValue["error"] = oss.str();
                    asyncResp->res.result(
                        boost::beast::http::status::not_found);
                    return;
                }
                else
                {
                    dbus::utility::getProperty<bool>(
                        "xyz.openbmc_project.mail",
                        "/xyz/openbmc_project/mail/alert",
                        "xyz.openbmc_project.mail.alert.primary", "Enable",
                        [asyncResp,
                         username](const boost::system::error_code& ec,
                                   const bool primarySMTPEnable) {
                            if (ec)
                            {
                                BMCWEB_LOG_ERROR("DBUS response error {}", ec);
                                return;
                            }
                            if (primarySMTPEnable)
                            {
                                checkSMTPMailId(asyncResp, username);
                            }
                            else
                            {
                                dbus::utility::getProperty<bool>(
                                    "xyz.openbmc_project.mail",
                                    "/xyz/openbmc_project/mail/alert",
                                    "xyz.openbmc_project.mail.alert.secondary",
                                    "Enable",
                                    [asyncResp, username](
                                        const boost::system::error_code& ec,
                                        const bool secondarySMTPEnable) {
                                        if (ec)
                                        {
                                            BMCWEB_LOG_ERROR(
                                                "DBUS response error {}", ec);
                                            return;
                                        }
                                        if (!secondarySMTPEnable)
                                        {
                                            BMCWEB_LOG_ERROR(
                                                "SMTP servers disabled, checking mail configuration");
                                            checkSMTPMailId(asyncResp, username,
                                                            true);
                                        }
                                        else
                                        {
                                            checkSMTPMailId(asyncResp,
                                                            username);
                                        }
                                    });
                            }
                        });
                }
            });
    }
    else
    {
        asyncResp->res.jsonValue["error"] = "Couldn't interpret UserName";
        asyncResp->res.result(boost::beast::http::status::bad_request);
    }
}

inline void handleValidateOTP(
    const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    std::string_view contentType = req.getHeaderValue("content-type");
    std::string username;
    std::string verificationcode;
    std::string password;

    nlohmann::json loginCredentials;

    if (contentType.starts_with("application/json"))
    {
        loginCredentials = nlohmann::json::parse(req.body(), nullptr, false);
        if (loginCredentials.is_discarded())
        {
            BMCWEB_LOG_DEBUG("Bad json in request");
            asyncResp->res.result(boost::beast::http::status::bad_request);
            return;
        }

        nlohmann::json::iterator userIt = loginCredentials.find("username");
        nlohmann::json::iterator verificationcodeIt =
            loginCredentials.find("verificationcode");
        nlohmann::json::iterator passwordIt = loginCredentials.find("password");

        if (userIt != loginCredentials.end() &&
            verificationcodeIt != loginCredentials.end() &&
            passwordIt != loginCredentials.end())
        {
            const std::string* userStr = userIt->get_ptr<const std::string*>();
            const std::string* verificationcodeStr =
                verificationcodeIt->get_ptr<const std::string*>();
            const std::string* passwordStr =
                passwordIt->get_ptr<const std::string*>();

            if (userStr != nullptr && verificationcodeStr != nullptr &&
                passwordStr != nullptr)
            {
                username = *userStr;
                verificationcode = *verificationcodeStr;
                password = *passwordStr;
            }
        }
    }
    else
    {
        username = req.getHeaderValue("username");
        verificationcode = req.getHeaderValue("verificationcode");
        password = req.getHeaderValue("password");
    }

    if (!username.empty() && !verificationcode.empty() && !password.empty())
    {
        crow::connections::systemBus->async_method_call(
            [asyncResp](const boost::system::error_code& ec, bool response) {
                if (ec)
                {
                    BMCWEB_LOG_DEBUG("DBUS response error {}", ec);
                    return;
                }
                if (!response)
                {
                    asyncResp->res.jsonValue["error"] =
                        "Failed to validate OTP code";
                    asyncResp->res.result(
                        boost::beast::http::status::bad_request);
                }
            },
            "xyz.openbmc_project.User.Manager", "/xyz/openbmc_project/user",
            "xyz.openbmc_project.User.Manager", "OTPValidationPasswordUpdate",
            username, verificationcode, password);
    }
    else
    {
        asyncResp->res.jsonValue["error"] =
            "Required properties are missing from the request";
        asyncResp->res.result(boost::beast::http::status::bad_request);
    }
}
inline void requestRoutes(App& app)
{
    BMCWEB_ROUTE(app, "/login/")
        .methods(boost::beast::http::verb::post)(handleLogin);

    BMCWEB_ROUTE(app, "/logout/")
        .methods(boost::beast::http::verb::post)(handleLogout);

    BMCWEB_ROUTE(app, "/generate_otp")
        .methods(boost::beast::http::verb::post)(handleGenerateOTP);

    BMCWEB_ROUTE(app, "/validate_otp")
        .methods(boost::beast::http::verb::post)(handleValidateOTP);
}
} // namespace login_routes
} // namespace crow
