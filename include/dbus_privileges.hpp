// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once

#include "async_resp.hpp"
#include "dbus_utility.hpp"
#include "error_messages.hpp"
#include "http_request.hpp"
#include "http_response.hpp"
#include "logging.hpp"
#include "privileges.hpp"
#include "routing/baserule.hpp"
#include "sessions.hpp"
#include "utils/dbus_utils.hpp"
#include "utils/ip_utils.hpp"

#include <boost/beast/http/status.hpp>
#include <boost/url/format.hpp>
#include <sdbusplus/unpack_properties.hpp>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace crow
{
// Cache structure for user properties
struct UserPropertiesCache
{
    std::string userRole;
    bool remoteUser = false;
    std::optional<bool> passwordExpired;
    std::optional<std::vector<std::string>> userGroups;
    bool isValid = false;
};

// Static cache storage
static UserPropertiesCache cachedUserProperties;

// Populate session with user information.
inline bool populateUserInfo(
    persistent_data::UserSession& session,
    const dbus::utility::DBusPropertiesMap& userInfoMap)
{
    std::string userRole;
    bool remoteUser = false;
    std::optional<bool> passwordExpired;
    std::optional<std::vector<std::string>> userGroups;

    const bool success = sdbusplus::unpackPropertiesNoThrow(
        redfish::dbus_utils::UnpackErrorPrinter(), userInfoMap, "UserPrivilege",
        userRole, "RemoteUser", remoteUser, "UserPasswordExpired",
        passwordExpired, "UserGroups", userGroups);

    if (!success)
    {
        if (userInfoMap.empty())
        {
            // D-Bus call succeeded but returned no properties — user not
            // configured; do NOT fall back to cache of another user
            BMCWEB_LOG_ERROR(
                "D-Bus returned empty properties for user '{}', denying access",
                session.username);
            return false;
        }
        if (userRole.empty())
        {
            // D-Bus returned a map but UserPrivilege key is missing — do NOT
            // fall back to cache of another user
            BMCWEB_LOG_ERROR(
                "UserPrivilege missing from D-Bus response for user '{}', denying access",
                session.username);
            return false;
        }
        if (cachedUserProperties.isValid)
        {
            userRole = cachedUserProperties.userRole;
            remoteUser = cachedUserProperties.remoteUser;
            passwordExpired = cachedUserProperties.passwordExpired;
            userGroups = cachedUserProperties.userGroups;
        }
        else
        {
            BMCWEB_LOG_ERROR("No cached user properties available");
            return false;
        }
    }
    else
    {
        cachedUserProperties.userRole = userRole;
        cachedUserProperties.remoteUser = remoteUser;
        cachedUserProperties.passwordExpired = passwordExpired;
        cachedUserProperties.userGroups = userGroups;
        cachedUserProperties.isValid = true;
    }

    if (!remoteUser && (!passwordExpired || !userGroups))
    {
        BMCWEB_LOG_ERROR(
            "Missing UserPasswordExpired or UserGroups property for local user");
        return false;
    }

    session.userRole = userRole;
    BMCWEB_LOG_DEBUG("userName = {} userRole = {}", session.username, userRole);
    // Set isConfigureSelfOnly based on D-Bus results.  This
    // ignores the results from both pamAuthenticateUser and the
    // value from any previous use of this session.
    session.isConfigureSelfOnly = passwordExpired.value_or(false);

    session.userGroups.clear();
    if (userGroups)
    {
        session.userGroups.swap(*userGroups);
    }

    return true;
}

inline bool isUserPrivileged(
    Request& req, const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    BaseRule& rule)
{
    if (req.session == nullptr)
    {
        return false;
    }

    if (req.session->userRole.empty())
    {
        BMCWEB_LOG_ERROR("User '{}' has empty userRole, denying access",
                         req.session->username);
        asyncResp->res.result(boost::beast::http::status::forbidden);
        redfish::messages::insufficientPrivilege(asyncResp->res);
        return false;
    }
    // Get the user's privileges from the role
    redfish::Privileges userPrivileges =
        redfish::getUserPrivileges(*req.session);

    // Modify privileges if isConfigureSelfOnly.
    if (req.session->isConfigureSelfOnly)
    {
        // Remove all privileges except ConfigureSelf
        userPrivileges =
            userPrivileges.intersection(redfish::Privileges{"ConfigureSelf"});
        BMCWEB_LOG_DEBUG("Operation limited to ConfigureSelf");
    }

    if (!rule.checkPrivileges(userPrivileges))
    {
        asyncResp->res.result(boost::beast::http::status::forbidden);
        if (req.session->isConfigureSelfOnly)
        {
            redfish::messages::passwordChangeRequired(
                asyncResp->res,
                boost::urls::format("/redfish/v1/AccountService/Accounts/{}",
                                    req.session->username));
        }
        return false;
    }

    req.userRole = req.session->userRole;
    return true;
}

inline bool afterGetUserInfoValidate(
    Request& req, const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    BaseRule& rule, const dbus::utility::DBusPropertiesMap& userInfoMap)
{
    if (!populateUserInfo(*req.session, userInfoMap))
    {
        BMCWEB_LOG_DEBUG(
            "Failed to populate user information; Insufficient Privilege");
        redfish::messages::insufficientPrivilege(asyncResp->res);
        return false;
    }
    else if (req.session == nullptr)
    {
        BMCWEB_LOG_ERROR("Failed to populate user information");
        asyncResp->res.result(
            boost::beast::http::status::internal_server_error);
        return false;
    }

    if (!isUserPrivileged(req, asyncResp, rule))
    {
        // User is not privileged
        // Only add insufficientPrivilege error when it's not ConfigureSelfOnly
        if (req.session && !req.session->isConfigureSelfOnly)
        {
            BMCWEB_LOG_ERROR("Insufficient Privilege");
            redfish::messages::insufficientPrivilege(asyncResp->res);
        }
        return false;
    }

    return true;
}

inline void handleRequestUserInfo(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const boost::system::error_code& ec,
    std::move_only_function<void(const dbus::utility::DBusPropertiesMap&)>
        callback,
    const dbus::utility::DBusPropertiesMap& userInfoMap)
{
<<<<<<< HEAD
    std::string ipStr = redfish::ip_util::stripIPv6ZoneId(
        redfish::ip_util::extractIPv4FromMappedIPv6(serverIp));
=======
    if (ec)
    {
        BMCWEB_LOG_WARNING("GetUserInfo failed with error of {}", ec);
        if (ec.value() == boost::system::errc::io_error)
        {
            BMCWEB_LOG_WARNING(
                "There is io error when calling the user manager service, this suggests the user doesn't have permission to access");
            asyncResp->res.result(boost::beast::http::status::unauthorized);
            return;
        }
        if (ec.value() == boost::system::errc::host_unreachable)
        {
            BMCWEB_LOG_ERROR(
                "User manager service not reachable, this suggests the user manager service is not healthy");
            asyncResp->res.result(
                boost::beast::http::status::internal_server_error);
            return;
        }
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8

        BMCWEB_LOG_ERROR("Unhandled error code {} for GetUserInfo", ec.value());
        asyncResp->res.result(
            boost::beast::http::status::internal_server_error);
        return;
    }
    callback(userInfoMap);
}

inline void requestUserInfo(
    const std::string& username,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const boost::asio::ip::address& serverIp,
    std::move_only_function<void(const dbus::utility::DBusPropertiesMap&)>&&
        callback)
{
    std::string ipStr = redfish::ip_util::stripIPv6ZoneId(
        redfish::ip_util::extractIPv4FromMappedIPv6(serverIp));

    dbus::utility::async_method_call(
        asyncResp,
        [asyncResp, callback = std::move(callback), serverIp](
            const boost::system::error_code& ec,
            const dbus::utility::DBusPropertiesMap& userInfoMap) mutable {
            handleRequestUserInfo(asyncResp, ec, std::move(callback),
                                  userInfoMap);
        },
        "xyz.openbmc_project.User.Manager", "/xyz/openbmc_project/user",
        "xyz.openbmc_project.User.Manager", "GetUserInfo", username, ipStr);
}

inline void validatePrivilege(
    const std::shared_ptr<Request>& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp, BaseRule& rule,
    std::move_only_function<void()>&& callback)
{
    if (req->session == nullptr)
    {
        return;
    }

    requestUserInfo(
        req->session->username, asyncResp, req->serverIPAddress,
        [req, asyncResp, &rule, callback = std::move(callback)](
            const dbus::utility::DBusPropertiesMap& userInfoMap) mutable {
            if (afterGetUserInfoValidate(*req, asyncResp, rule, userInfoMap))
            {
                callback();
            }
        });
}

inline void getUserInfo(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                        const std::string& username,
                        std::shared_ptr<persistent_data::UserSession>& session,
                        const boost::asio::ip::address& serverIp,
                        std::move_only_function<void()>&& callback)
{
    requestUserInfo(
        username, asyncResp, serverIp,
        [asyncResp, session, callback = std::move(callback)](
            const dbus::utility::DBusPropertiesMap& userInfoMap) mutable {
            if (!populateUserInfo(*session, userInfoMap))
            {
                BMCWEB_LOG_ERROR("Failed to populate user information");
                asyncResp->res.result(
                    boost::beast::http::status::internal_server_error);
                return;
            }
            callback();
        });
}

} // namespace crow
