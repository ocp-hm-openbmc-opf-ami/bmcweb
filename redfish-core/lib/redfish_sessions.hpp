// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
// SPDX-FileCopyrightText: Copyright 2018 Intel Corporation
#pragma once

#include "account_service.hpp"
#include "app.hpp"
#include "async_resp.hpp"
#include "cookies.hpp"
#include "dbus_privileges.hpp"
#include "error_messages.hpp"
#include "generated/enums/session.hpp"
#include "http/utility.hpp"
#include "http_request.hpp"
#include "http_response.hpp"
#include "pam_authenticate.hpp"
#include "persistent_data.hpp"
#include "privileges.hpp"
#include "query.hpp"
#include "registries/privilege_registry.hpp"
#include "sdbusplus/unpack_properties.hpp"
#include "system_utils.hpp"
#include "user_info_utils.hpp"
#include "utils/json_utils.hpp"

#include <security/_pam_types.h>

#include <boost/beast/http/field.hpp>
#include <boost/beast/http/status.hpp>
#include <boost/beast/http/verb.hpp>
#include <boost/url/format.hpp>

#include <charconv>
<<<<<<< HEAD
=======
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
#include <string>
#include <utility>
#include <vector>

namespace redfish
{
constexpr const char* SessionManagerService =
    "xyz.openbmc_project.SessionManager";
constexpr const char* SessionManagerObj = "/xyz/openbmc_project/SessionManager";
constexpr uint64_t kMinSessionTimeoutSeconds = 30;
constexpr uint64_t kMaxSessionTimeoutSeconds = 86400;
std::vector<std::string> SessionManagerObjpath = {
    "/xyz/openbmc_project/SessionManager/kvm",
    "/xyz/openbmc_project/SessionManager/web",
    "/xyz/openbmc_project/SessionManager/vmedia",
    "/xyz/openbmc_project/SessionManager/ssh"};
std::vector<std::string> SessionInterfaces = {
    "xyz.openbmc_project.SessionManager.KvmSessionInfo",
    "xyz.openbmc_project.SessionManager.WebSessionInfo",
    "xyz.openbmc_project.SessionManager.VmediaSessionInfo",
    "xyz.openbmc_project.SessionManager.SshSessionInfo"};
std::vector<std::string> SessionProperties = {
    "KvmSessionInfo", "WebSessionInfo", "VmediaSessionInfo", "SshSessionInfo"};
constexpr const char* DBUS_PROPERTY_IFACE = "org.freedesktop.DBus.Properties";

using sessionInfo = std::tuple<uint8_t, std::string, std::string, uint8_t,
                               uint8_t, uint8_t, std::string>;
using sessionsInfo =
    std::tuple<uint8_t, std::string, std::string, uint8_t, uint8_t, uint8_t>;
using vmsessionInfo = std::tuple<uint8_t, std::string, std::string, uint8_t,
                                 uint8_t, uint8_t, std::string, std::string>;

using sessionRet = std::vector<sessionInfo>;
using sessionsRet = std::vector<sessionsInfo>;
using vmsessionRet = std::vector<vmsessionInfo>;
using propertyValue = std::variant<std::vector<sessionInfo>>;
using SesspropertyValue = std::variant<std::vector<sessionsInfo>>;
using vmpropertyValue = std::variant<std::vector<vmsessionInfo>>;

using privPropertyValue = std::variant<uint8_t, uint16_t, uint64_t, std::string,
                                       std::vector<std::string>, bool>;
enum sessionType
{
    KVM = 0,
    WEB = 1,
    VMEDIA = 2,
    SSH = 3
};

const propertyValue getSessiondata(const std::string& interface,
                                   const std::string& propertyName)
{
    propertyValue value;
    auto b = sdbusplus::bus::new_default_system();
    auto method = b.new_method_call(SessionManagerService, SessionManagerObj,
                                    DBUS_PROPERTY_IFACE, "Get");
    method.append(interface, propertyName);
    auto reply = b.call(method);
    reply.read(value);
    return value;
}

uint16_t getControlServicePort(const std::string& serviceName)
{
    PropertyValue property;
    uint16_t portNumber = 0;
    try
    {
        auto bus = sdbusplus::bus::new_default_system();
        std::string objectPath =
            "/xyz/openbmc_project/control/service/" + serviceName;

        auto method = bus.new_method_call(
            "xyz.openbmc_project.Control.Service.Manager", objectPath.c_str(),
            "org.freedesktop.DBus.Properties", "Get");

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
            BMCWEB_LOG_DEBUG("Property is not of type uint16_t");
        }
    }
    catch (const std::exception& e)
    {
        BMCWEB_LOG_DEBUG("Error retrieving port number from D-Bus for {}: {}",
                         serviceName, e.what());
    }

    return portNumber;
}

uint16_t getBmcwebPort()
{
    return getControlServicePort("bmcweb");
}

uint16_t getkvmPort(const std::string& serviceName)
{
    return getControlServicePort(serviceName);
}

inline void requestKvmSessionServiceValue(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& serviceName, const char* dbusInterface,
    const char* dbusProperty, const char* jsonPropertyName)
{
    const std::string servicePath =
        "/xyz/openbmc_project/control/service/" + serviceName;
    crow::connections::systemBus->async_method_call(
        [asyncResp,
         jsonPropertyName](const boost::system::error_code ec,
                           const std::variant<uint64_t, uint16_t>& value) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG("failed to get property Value  ", ec);
                return;
            }

            asyncResp->res.jsonValue["Oem"]["Ami"]["@odata.id"] =
                "/redfish/v1/SessionService#/Oem/Ami";
            asyncResp->res.jsonValue["Oem"]["Ami"]["@odata.type"] =
                json_util::odataType("AmiSessionService", "AmiSessionService");
            if (const uint64_t* timeout = std::get_if<uint64_t>(&value))
            {
                asyncResp->res.jsonValue["Oem"]["Ami"][jsonPropertyName] =
                    *timeout;
                return;
            }

            if (const uint16_t* port = std::get_if<uint16_t>(&value))
            {
                asyncResp->res.jsonValue["Oem"]["Ami"][jsonPropertyName] =
                    *port;
            }
        },
        "xyz.openbmc_project.Control.Service.Manager", servicePath,
        "org.freedesktop.DBus.Properties", "Get", dbusInterface, dbusProperty);
}

template <typename ValueType>
inline void setControlServiceProperty(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& serviceName, const char* dbusInterface,
    const char* dbusProperty, ValueType value)
{
    const std::string servicePath =
        "/xyz/openbmc_project/control/service/" + serviceName;
    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code ec) {
            if (ec)
            {
                BMCWEB_LOG_ERROR("Error patching {}", ec);
                messages::internalError(asyncResp->res);
                return;
            }
            messages::success(asyncResp->res);
        },
        "xyz.openbmc_project.Control.Service.Manager", servicePath,
        "org.freedesktop.DBus.Properties", "Set", dbusInterface, dbusProperty,
        std::variant<ValueType>(value));
}

inline bool isKvmPortConflict(uint16_t port)
{
    if (port == getkvmPort("start_2dipkvm"))
    {
        return true;
    }
    return system_utils::isDualHostEnabled() &&
           port == getkvmPort("start_2dipkvm1");
}

inline void fillSessionObject(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const persistent_data::UserSession& session, const std::string& ipAdd)
{
    asyncResp->res.jsonValue["Id"] = session.uniqueId;
    asyncResp->res.jsonValue["UserName"] = session.username;
    asyncResp->res.jsonValue["Oem"]["Ami"]["UserId"] = session.userId;

    crow::user_info_utils::getUserInfo(
        session.username, ipAdd,
        [asyncResp](const crow::user_info_utils::UserInfoData& info) {
            nlohmann::json::array_t roles;
            roles.emplace_back(info.roleId);
            asyncResp->res.jsonValue["Roles"] = std::move(roles);
        });

    asyncResp->res.jsonValue["@odata.id"] = boost::urls::format(
        "/redfish/v1/SessionService/Sessions/{}", session.uniqueId);
    asyncResp->res.jsonValue["@odata.type"] = json_util::odataType("Session");
    asyncResp->res.jsonValue["Name"] = "Redfish User Session";
    asyncResp->res.jsonValue["Description"] = "Manager User Session";
    asyncResp->res.jsonValue["ClientOriginIPAddress"] = session.clientIp;
    asyncResp->res.jsonValue["SessionType"] = session.AMIsessionType;
    if (session.clientId)
    {
        asyncResp->res.jsonValue["Context"] = *session.clientId;
    }

    std::string creationMessageId =
        "ResourceAdded:/redfish/v1/SessionService/Sessions/" + session.uniqueId;
    EventServiceManager::getInstance().resourceCreationDeletion(
        creationMessageId);
}

inline session::SessionTypes getSessionType(int sessionType)
{
    if (sessionType == 0)
        return session::SessionTypes::KVMIP;
    else if (sessionType == 1)
        return session::SessionTypes::WebUI;
    else if (sessionType == 2)
        return session::SessionTypes::VirtualMedia;
    else if (sessionType == 3)
        return session::SessionTypes::ManagerConsole;
    else
        return session::SessionTypes::Invalid;
}

inline std::string getprivilege(int priv)
{
    if (priv == 1)
        return "Callback";
    else if (priv == 2)
        return "ReadOnly"; // As per the IPMI specification, the User
                           // privilege level maps to ReadOnly.
    else if (priv == 3)
        return "Operator";
    else if (priv == 4)
        return "Administrator";
    else if (priv == 5)
        return "OEM Proprietary";
    else
        return "";
}

bool validateSessionAccess(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                           const crow::Request& req,
                           const std::string& targetUserName)
{
    // User must be authenticated to access sessions
    if (req.session == nullptr)
    {
        messages::insufficientPrivilege(asyncResp->res);
        return false;
    }

    // User can access their own sessions or if they have ConfigureUsers
    // privilege
    if (targetUserName != req.session->username)
    {
        Privileges effectiveUserPrivileges =
            redfish::getUserPrivileges(*req.session);

        if (!effectiveUserPrivileges.isSupersetOf({"ConfigureUsers"}))
        {
            messages::insufficientPrivilege(asyncResp->res);
            return false;
        }
    }

    return true;
}

inline bool parseSessionId(const std::string& sessionId, int& sessId)
{
    // Expected format: <Type>_Session_<number>
    size_t pos = sessionId.rfind('_');
    std::string_view sessionNumber =
        std::string_view(sessionId).substr(pos + 1);
    auto [ptr, ec] =
        std::from_chars(sessionNumber.data(),
                        sessionNumber.data() + sessionNumber.size(), sessId);
    return ec == std::errc{} &&
           ptr == sessionNumber.data() + sessionNumber.size();
}

inline void getSessionInfo(
    std::shared_ptr<bmcweb::AsyncResp> asyncResp, const crow::Request& req,
    const std::string& interface, const std::string& propertyName,
    std::string SessionManagerObjpath, std::string sessionId, bool& found)
{
    int SessId = 0;
    if (!parseSessionId(sessionId, SessId))
    {
        return;
    }

    if (SessionManagerObjpath.find("vmedia") != std::string::npos)
    {
        vmpropertyValue value;
        auto b = sdbusplus::bus::new_default_system();
        auto method = b.new_method_call(SessionManagerService,
                                        SessionManagerObjpath.c_str(),
                                        DBUS_PROPERTY_IFACE, "Get");
        method.append(interface, propertyName);
        auto reply = b.call(method);
        reply.read(value);

        if (std::holds_alternative<vmsessionRet>(value))
        {
            vmsessionRet& vec = std::get<vmsessionRet>(value);
            for (const auto& tuple : vec)
            {
                int id;
                std::string IpAddess;
                std::string userName;
                int SessionType;
                int privilege;
                int UserId;
                std::string additionalConfigValue;
                std::string additionalConfigId;

                std::tie(id, IpAddess, userName, SessionType, privilege, UserId,
                         additionalConfigValue, additionalConfigId) = tuple;
                if (SessId == id)
                {
                    // Verify session ownership or ConfigureUsers privilege
                    if (!validateSessionAccess(asyncResp, req, userName))
                    {
                        return;
                    }

                    found = true;
                    asyncResp->res.jsonValue["Id"] = sessionId;
                    asyncResp->res.jsonValue["UserName"] = userName;
                    asyncResp->res.jsonValue["@odata.id"] =
                        "/redfish/v1/SessionService/"
                        "Sessions/" +
                        sessionId;
                    asyncResp->res.jsonValue["@odata.type"] =
                        json_util::odataType("Session");
                    const std::string sessionTypeStr =
                        nlohmann::json(getSessionType(SessionType))
                            .get<std::string>();
                    asyncResp->res.jsonValue["Name"] =
                        sessionTypeStr + " User Session";
                    asyncResp->res.jsonValue["Description"] =
                        "Manager User Session";
                    asyncResp->res.jsonValue["ClientOriginIPAddress"] =
                        IpAddess;

                    asyncResp->res.jsonValue["Oem"]["Ami"]["MountType"] =
                        additionalConfigValue;
                    asyncResp->res.jsonValue["Oem"]["Ami"]["SlotId"] =
                        additionalConfigId;

                    asyncResp->res.jsonValue["SessionType"] =
                        getSessionType(SessionType);
                    nlohmann::json::array_t roles;
                    roles.emplace_back(getprivilege(privilege));
                    asyncResp->res.jsonValue["Roles"] = std::move(roles);
                    asyncResp->res.jsonValue["Oem"]["Ami"]["UserId"] = UserId;

                    asyncResp->res.jsonValue["Oem"]["Ami"]["@odata.type"] =
                        json_util::odataType("AMISessions", "VmediaSession");
                }
            }
        }
    }
    else
    {
        SesspropertyValue value;
        auto b = sdbusplus::bus::new_default_system();
        auto method = b.new_method_call(SessionManagerService,
                                        SessionManagerObjpath.c_str(),
                                        DBUS_PROPERTY_IFACE, "Get");
        method.append(interface, propertyName);
        auto reply = b.call(method);
        reply.read(value);
        if (std::holds_alternative<sessionsRet>(value))
        {
            sessionsRet& vec = std::get<sessionsRet>(value);
            for (const auto& tuple : vec)
            {
                int id;
                std::string IpAddess;
                std::string userName;
                int SessionType;
                int privilege;
                int UserId;
                std::tie(id, IpAddess, userName, SessionType, privilege,
                         UserId) = tuple;
                if (SessId == id)
                {
                    found = true;
                    asyncResp->res.jsonValue["Id"] = sessionId;
                    asyncResp->res.jsonValue["UserName"] = userName;
                    asyncResp->res.jsonValue["@odata.id"] =
                        "/redfish/v1/SessionService/"
                        "Sessions/" +
                        sessionId;
                    asyncResp->res.jsonValue["@odata.type"] =
                        json_util::odataType("Session");
                    const std::string sessionTypeStr =
                        nlohmann::json(getSessionType(SessionType))
                            .get<std::string>();
                    asyncResp->res.jsonValue["Name"] =
                        sessionTypeStr + " User Session";
                    asyncResp->res.jsonValue["Description"] =
                        "Manager User Session";
                    asyncResp->res.jsonValue["ClientOriginIPAddress"] =
                        IpAddess;
                    asyncResp->res.jsonValue["SessionType"] =
                        getSessionType(SessionType);
                    nlohmann::json::array_t roles;
                    roles.emplace_back(getprivilege(privilege));
                    asyncResp->res.jsonValue["Roles"] = std::move(roles);
                    asyncResp->res.jsonValue["Oem"]["Ami"]["UserId"] = UserId;
                    if (SessionType == KVM)
                    {
                        asyncResp->res.jsonValue["Oem"]["Ami"]["@odata.type"] =
                            json_util::odataType("AMISessions", "Session");
                    }
                    else if (SessionType == WEB)
                    {
                        asyncResp->res.jsonValue["Oem"]["Ami"]["@odata.type"] =
                            json_util::odataType("AMISessions", "Session");
                    }
                    else if (SessionType == SSH)
                    {
                        asyncResp->res.jsonValue["Oem"]["Ami"]["@odata.type"] =
                            json_util::odataType("AMISessions", "Session");
                    }
                }
            }
        }
    }
}

inline void handleSessionHead(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& /*sessionId*/)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    asyncResp->res.clearHeader(boost::beast::http::field::allow);
    asyncResp->res.addHeader("Allow", "GET,DELETE,HEAD");
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/Session/Session.json>; rel=describedby");
}

inline void handleSessionGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& sessionId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (membersResponsePost(req, asyncResp, sessionId) ==
        membersResponse::postNotAllowed)
    {
        return;
    }
    asyncResp->res.addHeader("Allow", "GET, HEAD, DELETE");
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/Session/Session.json>; rel=describedby");

    // Note that control also reaches here via doPost and doDelete.
    auto session =
        persistent_data::SessionStore::getInstance().getSessionByUid(sessionId);

    if (session)
    {
        // Verify session ownership or ConfigureUsers privilege
        if (!validateSessionAccess(asyncResp, req, session->username))
        {
            return;
        }

        std::string ipStr =
            redfish::ip_util::extractIPv4FromMappedIPv6(req.serverIPAddress);
        fillSessionObject(asyncResp, *session, ipStr);
        return;
    }

    bool found = false;
    // Session management
    if (sessionId.find("Session_") != std::string::npos)
    {
        if (sessionId.find("KVM_") != std::string::npos)
        {
            getSessionInfo(asyncResp, req, SessionInterfaces[0],
                           SessionProperties[0], SessionManagerObjpath[0],
                           sessionId, found);
        }
        if (sessionId.find("WEB_") != std::string::npos)
        {
            getSessionInfo(asyncResp, req, SessionInterfaces[1],
                           SessionProperties[1], SessionManagerObjpath[1],
                           sessionId, found);
        }
        if (sessionId.find("VMEDIA_") != std::string::npos)
        {
            getSessionInfo(asyncResp, req, SessionInterfaces[2],
                           SessionProperties[2], SessionManagerObjpath[2],
                           sessionId, found);
        }
        if (sessionId.find("SSH_") != std::string::npos)
        {
            getSessionInfo(asyncResp, req, SessionInterfaces[3],
                           SessionProperties[3], SessionManagerObjpath[3],
                           sessionId, found);
        }
        // Session details found
        if (found == true)
            return;
    }

    // Check the IPMI sessions and get session info
    std::array<std::string, 1> interfaces = {
        "xyz.openbmc_project.Ipmi.SessionInfo"};
    crow::connections::systemBus->async_method_call(
        [asyncResp,
         sessionId](const boost::system::error_code ec,
                    const dbus::utility::MapperGetSubTreeResponse& subtree) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG(
                    "Error in querying GetSubTree with Object Mapper. {}", ec);
                messages::internalError(asyncResp->res);
                return;
            }
            if (subtree.size() == 0)
            {
                BMCWEB_LOG_DEBUG("Can't find  Session Info Attributes!");
                messages::resourceNotFound(asyncResp->res, "Session",
                                           sessionId);
                return;
            }
            bool ipmiSessionFound = false;
            std::string ipmiSessionService;
            std::string ipmiSessionInfPath;
            for (const auto& [ipmiSessionPath, object] : subtree)
            {
                if (ipmiSessionPath.empty() || object.empty())
                {
                    BMCWEB_LOG_DEBUG("Session Info Attributes mapper error!");
                    continue;
                }
                if (!boost::ends_with(ipmiSessionPath, sessionId))
                {
                    continue;
                }
                ipmiSessionFound = true;
                ipmiSessionService = object[0].first;
                ipmiSessionInfPath = ipmiSessionPath;
                break;
            }
            if (!ipmiSessionFound)
            {
                messages::resourceNotFound(asyncResp->res, "Session",
                                           sessionId);
                return;
            }
            if (ipmiSessionService.empty())
            {
                BMCWEB_LOG_DEBUG("Session Info Attributes mapper error!");
                messages::internalError(asyncResp->res);
                return;
            }
            crow::connections::systemBus->async_method_call(
                [asyncResp, sessionId](
                    const boost::system::error_code ec2,
                    const std::vector<std::pair<
                        std::string, std::variant<std::monostate, std::string,
                                                  uint32_t>>>& properties) {
                    if (ec2)
                    {
                        BMCWEB_LOG_DEBUG(
                            "Error in querying Session Info State property {}",
                            ec2);
                        messages::internalError(asyncResp->res);
                        return;
                    }
                    std::string userName = "";
                    uint32_t remoteIpAddr;
                    try
                    {
                        sdbusplus::unpackProperties(properties, "Username",
                                                    userName, "RemoteIPAddr",
                                                    remoteIpAddr);
                        asyncResp->res.jsonValue["Id"] = sessionId;
                        asyncResp->res.jsonValue["UserName"] = userName;
                        asyncResp->res.jsonValue["@odata.id"] =
                            "/redfish/v1/SessionService/"
                            "Sessions/" +
                            sessionId;
                        asyncResp->res.jsonValue["@odata.type"] =
                            json_util::odataType("Session");
                        asyncResp->res.jsonValue["Name"] = "User Session";
                        asyncResp->res.jsonValue["Description"] =
                            "Manager User Session";
                        struct in_addr ipAddr;
                        ipAddr.s_addr = remoteIpAddr;
                        asyncResp->res.jsonValue["ClientOriginIPAddress"] =
                            inet_ntoa(ipAddr);
                        asyncResp->res.jsonValue["SessionType"] = "IPMI";
                    }
                    catch (
                        const sdbusplus::exception::UnpackPropertyError& error)
                    {
                        BMCWEB_LOG_ERROR("{}", error.what());
                        messages::internalError(asyncResp->res);
                        return;
                    }
                    return;
                },
                ipmiSessionService, ipmiSessionInfPath,
                "org.freedesktop.DBus.Properties", "GetAll",
                "xyz.openbmc_project.Ipmi.SessionInfo");
        },
        "xyz.openbmc_project.ObjectMapper",
        "/xyz/openbmc_project/object_mapper",
        "xyz.openbmc_project.ObjectMapper", "GetSubTree", "/", 0, interfaces);
}

inline void handleSessionDelete(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& sessionId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    if (membersResponsePost(req, asyncResp, sessionId) ==
        membersResponse::postNotAllowed)
    {
        return;
    }
    std::string deletionMessageId =
        "ResourceRemoved:/redfish/v1/SessionService/Sessions/" + sessionId;

    if (sessionId.find('_') != std::string::npos)
    {
        int sessIdInt = 0;
        if (!parseSessionId(sessionId, sessIdInt))
        {
            messages::resourceNotFound(asyncResp->res, "Session", sessionId);
            return;
        }
        uint8_t SessId = static_cast<uint8_t>(sessIdInt);
        uint8_t sessType;
        uint8_t expiryreason = 1;
        std::string SessobjPath;
        std::string Sessinterface;
        std::string unregSessionType;

        if (sessionId.find("KVM_") != std::string::npos)
        {
            SessobjPath = SessionManagerObjpath[0];
            Sessinterface = SessionInterfaces[0];
            unregSessionType = "KvmSessionUnregister";
            sessType = KVM;
        }
        if (sessionId.find("WEB_") != std::string::npos)
        {
            SessobjPath = SessionManagerObjpath[1];
            Sessinterface = SessionInterfaces[1];
            unregSessionType = "WebSessionUnregister";
            sessType = WEB;
        }
        if (sessionId.find("VMEDIA_") != std::string::npos)
        {
            SessobjPath = SessionManagerObjpath[2];
            Sessinterface = SessionInterfaces[2];
            unregSessionType = "VmediaSessionUnregister";
            sessType = VMEDIA;
        }
        if (sessionId.find("SSH_") != std::string::npos)
        {
            SessobjPath = SessionManagerObjpath[3];
            Sessinterface = SessionInterfaces[3];
            unregSessionType = "SshSessionUnregister";
            sessType = SSH;
        }

        // Unregister session
        crow::connections::systemBus->async_method_call(
            [asyncResp, sessType, SessId, currentSession = req.session](
                const boost::system::error_code& ec, bool value) {
                if (ec)
                {
                    BMCWEB_LOG_DEBUG("Failed to unRegister: {}", ec);
                    messages::internalError(asyncResp->res);
                    return;
                }
                if (value)
                {
                    if (sessType == 1)
                    {
                        auto session =
                            persistent_data::SessionStore::getInstance()
                                .getSessionByUid(
                                    persistent_data::getUniqueIdFromSessionID(
                                        static_cast<uint8_t>(SessId)));
                        // If session type is Web, clear the session cookies
                        if (session)
                        {
                            if (currentSession != nullptr &&
                                currentSession->uniqueId ==
                                    (persistent_data::getUniqueIdFromSessionID(
                                        static_cast<uint8_t>(SessId))) &&
                                session->cookieAuth)
                            {
                                bmcweb::clearSessionCookies(asyncResp->res);
                            }
                            persistent_data::SessionStore::getInstance()
                                .removeSession(session);
                        }
                    }
                    asyncResp->res.result(
                        boost::beast::http::status::no_content);
                    return;
                }
            },
            SessionManagerService, SessobjPath, Sessinterface, unregSessionType,
            SessId, sessType, expiryreason);

        EventServiceManager::getInstance().resourceCreationDeletion(
            deletionMessageId);
        return;
    }

    auto session =
        persistent_data::SessionStore::getInstance().getSessionByUid(sessionId);

    // Perform a proper ConfigureSelf authority check.  If a
    // session is being used to DELETE some other user's session,
    // then the ConfigureSelf privilege does not apply.  In that
    // case, perform the authority check again without the user's
    // ConfigureSelf privilege.
    if (session)
    {
        // Verify session ownership or ConfigureUsers privilege
        if (!validateSessionAccess(asyncResp, req, session->username))
        {
            return;
        }

        if (req.session != nullptr && req.session->uniqueId == sessionId &&
            session->cookieAuth)
        {
            bmcweb::clearSessionCookies(asyncResp->res);
        }

        persistent_data::SessionStore::getInstance().removeSession(session);
        asyncResp->res.result(boost::beast::http::status::no_content);
        EventServiceManager::getInstance().resourceCreationDeletion(
            deletionMessageId);
        return;
    }

    // Check is it IPMI session and delete that session
    std::array<std::string, 1> interfaces = {
        "xyz.openbmc_project.Ipmi.SessionInfo"};
    crow::connections::systemBus->async_method_call(
        [asyncResp, sessionId](const boost::system::error_code ec,
                               const std::vector<std::string>& ifaceList) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG(
                    "Error in querying GetSubTreePaths with Object Mapper. {}",
                    ec);
                messages::internalError(asyncResp->res);
                return;
            }
            if (ifaceList.size() == 0)
            {
                BMCWEB_LOG_DEBUG("Can't find  Session Info Attributes!");
                return;
            }
            bool ipmiSessionFound = false;
            for (const std::string& ipmiSessionPath : ifaceList)
            {
                if (!boost::ends_with(ipmiSessionPath, sessionId))
                {
                    continue;
                }
                ipmiSessionFound = true;
                break;
            }
            if (ipmiSessionFound)
            {
                BMCWEB_LOG_DEBUG(
                    "Deleting IPMI session from Redfish is not allowed.");
                messages::actionNotSupported(
                    asyncResp->res, "deleting IPMI session from Redfish");
                return;
            }
            messages::resourceNotFound(asyncResp->res, "Session", sessionId);
            return;
        },
        "xyz.openbmc_project.ObjectMapper",
        "/xyz/openbmc_project/object_mapper",
        "xyz.openbmc_project.ObjectMapper", "GetSubTreePaths", "/", 0,
        interfaces);

    EventServiceManager::getInstance().resourceCreationDeletion(
        deletionMessageId);
}

inline nlohmann::json getSessionCollectionMembers()
{
    auto& store = persistent_data::SessionStore::getInstance();
    const std::vector<std::string> sessionIds = store.getAllUniqueIds();
    const auto& sessions = store.getSessions();

    nlohmann::json ret = nlohmann::json::array();

    for (const std::string& uid : sessionIds)
    {
        std::shared_ptr<persistent_data::UserSession> session = nullptr;

        for (const auto& s : sessions)
        {
            if (s && s->uniqueId == uid)
            {
                session = s;
                break;
            }
        }

        if (session == nullptr)
        {
            continue;
        }

        if (session->AMIsessionType != "Redfish")
        {
            continue;
        }
        nlohmann::json::object_t sessionJson;
        sessionJson["@odata.id"] =
            boost::urls::format("/redfish/v1/SessionService/Sessions/{}", uid);
        ret.emplace_back(std::move(sessionJson));
    }

    return ret;
}

inline void getSessions(std::shared_ptr<bmcweb::AsyncResp> asyncResp,
                        std::string interface, std::string Property,
                        std::string SessionManagerObjpath,
                        nlohmann::json& members)
{
    if ((SessionManagerObjpath.find("kvm") != std::string::npos) ||
        (SessionManagerObjpath.find("web") != std::string::npos) ||
        (SessionManagerObjpath.find("ssh") != std::string::npos))
    {
        dbus::utility::getProperty<std::vector<sessionsInfo>>(
            *crow::connections::systemBus, SessionManagerService,
            SessionManagerObjpath, interface, Property,
            [asyncResp, &members,
             Property](const boost::system::error_code ec,
                       const std::vector<sessionsInfo>& Sessions) {
                if (ec)
                {
                    BMCWEB_LOG_ERROR("DBus response error:{}", ec);
                    return;
                }
                std::vector<uint8_t> sessionIds;
                for (const auto& tuple : Sessions)
                {
                    uint8_t sessionId = std::get<0>(tuple);
                    sessionIds.push_back(sessionId);
                }
                std::string sessionPrefix;
                if (Property == "KvmSessionInfo")
                {
                    sessionPrefix = "KVM_";
                }
                else if (Property == "WebSessionInfo")
                {
                    sessionPrefix = "WEB_";
                }
                else if (Property == "SshSessionInfo")
                {
                    sessionPrefix = "SSH_";
                }

                for (uint64_t value : sessionIds)
                {
                    members.push_back(
                        {{"@odata.id", "/redfish/v1/SessionService/Sessions/" +
                                           sessionPrefix + "Session_" +
                                           std::to_string(value)}});
                }
            });
    }
    else if (SessionManagerObjpath.find("vmedia") != std::string::npos)
    {
        dbus::utility::getProperty<std::vector<vmsessionInfo>>(
            *crow::connections::systemBus, SessionManagerService,
            SessionManagerObjpath, interface, Property,
            [asyncResp, &members,
             Property](const boost::system::error_code ec,
                       const std::vector<vmsessionInfo>& Sessions) {
                if (ec)
                {
                    BMCWEB_LOG_ERROR("DBus response error:{}", ec);
                    return;
                }
                std::vector<uint8_t> sessionIds;
                for (const auto& tuple : Sessions)
                {
                    uint8_t sessionId = std::get<0>(tuple);
                    sessionIds.push_back(sessionId);
                }
                for (uint64_t value : sessionIds)
                {
                    members.push_back(
                        {{"@odata.id",
                          "/redfish/v1/SessionService/Sessions/VMEDIA_Session_" +
                              std::to_string(value)}});
                }
            });
    }
}

inline void handleSessionCollectionHead(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/SessionCollection.json>; rel=describedby");
}

inline void handleSessionCollectionGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/SessionCollection.json>; rel=describedby");

    asyncResp->res.jsonValue["Members"] = getSessionCollectionMembers();
    asyncResp->res.jsonValue["@odata.type"] =
        "#SessionCollection.SessionCollection";
    asyncResp->res.jsonValue["@odata.id"] =
        "/redfish/v1/SessionService/Sessions";
    asyncResp->res.jsonValue["Name"] = "Session Collection";
    asyncResp->res.jsonValue["Description"] = "Session Collection";

    // Collect IPMI sessions information
    std::array<std::string, 1> interfaces = {
        "xyz.openbmc_project.Ipmi.SessionInfo"};
    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code ec,
                    const std::vector<std::string>& ifaceList) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG(
                    "Error in querying GetSubTreePaths with Object Mapper. {}",
                    ec);
                messages::internalError(asyncResp->res);
                return;
            }
            if (ifaceList.size() == 0)
            {
                BMCWEB_LOG_DEBUG("Can't find  Session Info Attributes!");
                return;
            }
            for (const std::string& ipmiSessionPath : ifaceList)
            {
                std::filesystem::path filePath(ipmiSessionPath);
                std::string ipmiSessionID =
                    filePath.has_filename() ? filePath.filename() : "";
                if (!ipmiSessionID.empty() && ipmiSessionID != "0")
                {
                    asyncResp->res.jsonValue["Members"].push_back(
                        {{"@odata.id", "/redfish/v1/SessionService/Sessions/" +
                                           ipmiSessionID}});
                }
            }
            asyncResp->res.jsonValue["Members@odata.count"] =
                asyncResp->res.jsonValue["Members"].size();
        },
        "xyz.openbmc_project.ObjectMapper",
        "/xyz/openbmc_project/object_mapper",
        "xyz.openbmc_project.ObjectMapper", "GetSubTreePaths", "/", 0,
        interfaces);

    nlohmann::json& members = asyncResp->res.jsonValue["Members"];
    for (size_t i = 0; i < SessionInterfaces.size(); ++i)
    {
        getSessions(asyncResp, SessionInterfaces[i], SessionProperties[i],
                    SessionManagerObjpath[i], members);
    }
    asyncResp->res.jsonValue["Members@odata.count"] = members.size();
}

inline void handleActiveSessionCollectionGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/ActiveSessionCollection.json>; rel=describedby");
    nlohmann::json sessionsJson;

    auto collectSessions = [&](const std::string& path,
                               const std::string& iface,
                               const std::string& prop,
                               const std::string& sessionType,
                               auto& valueVariant) {
        auto bus = sdbusplus::bus::new_default_system();
        auto method = bus.new_method_call(SessionManagerService, path.c_str(),
                                          DBUS_PROPERTY_IFACE, "Get");
        method.append(iface, prop);
        auto reply = bus.call(method);
        reply.read(valueVariant);

        using VariantType = std::decay_t<decltype(valueVariant)>;
        if constexpr (std::is_same_v<VariantType, SesspropertyValue>)
        {
            if (std::holds_alternative<std::vector<sessionsInfo>>(valueVariant))
            {
                const auto& vec =
                    std::get<std::vector<sessionsInfo>>(valueVariant);
                for (const auto& tuple : vec)
                {
                    int id = std::get<0>(tuple);
                    nlohmann::json entry;
                    entry["@odata.id"] =
                        "/redfish/v1/SessionService/Sessions/" + sessionType +
                        "_Session_" + std::to_string(id);
                    sessionsJson[sessionType].push_back(entry);
                }
            }
        }
        else if constexpr (std::is_same_v<VariantType,
                                          vmpropertyValue>) // for vmedia
                                                            // sessions
        {
            if (std::holds_alternative<std::vector<vmsessionInfo>>(
                    valueVariant))
            {
                const auto& vec =
                    std::get<std::vector<vmsessionInfo>>(valueVariant);
                for (const auto& tuple : vec)
                {
                    int id = std::get<0>(tuple);
                    nlohmann::json entry;
                    entry["@odata.id"] =
                        "/redfish/v1/SessionService/Sessions/" + sessionType +
                        "_Session_" + std::to_string(id);
                    sessionsJson[sessionType].push_back(entry);
                }
            }
        }
    };
    SesspropertyValue kvmValue;
    collectSessions(SessionManagerObjpath[0], SessionInterfaces[0],
                    SessionProperties[0], "KVM", kvmValue);

    SesspropertyValue webValue;
    collectSessions(SessionManagerObjpath[1], SessionInterfaces[1],
                    SessionProperties[1], "WEB", webValue);

    vmpropertyValue vmediaValue;
    collectSessions(SessionManagerObjpath[2], SessionInterfaces[2],
                    SessionProperties[2], "VMEDIA", vmediaValue);

    SesspropertyValue sshValue;
    collectSessions(SessionManagerObjpath[3], SessionInterfaces[3],
                    SessionProperties[3], "SSH", sshValue);

    auto& store = persistent_data::SessionStore::getInstance();
    const std::vector<std::string> sessionIds = store.getAllUniqueIds();
    const auto& sessions = store.getSessions();
    for (const std::string& uid : sessionIds)
    {
        std::shared_ptr<persistent_data::UserSession> session = nullptr;

        for (const auto& s : sessions)
        {
            if (s && s->uniqueId == uid)
            {
                session = s;
                break;
            }
        }

        if (session == nullptr)
        {
            continue;
        }

        if (session->AMIsessionType != "Redfish")
        {
            continue;
        }
        nlohmann::json::object_t entry;
        entry["@odata.id"] = "/redfish/v1/SessionService/Sessions/" + uid;
        sessionsJson["REDFISH"].push_back(entry);
    }
    asyncResp->res.jsonValue["@odata.id"] =
        "/redfish/v1/SessionService/Oem/Ami/ActiveSessions";
    asyncResp->res.jsonValue["@odata.type"] =
        json_util::odataType("AmiActiveSessionCollection");
    asyncResp->res.jsonValue["Name"] = "Active Sessions Collection";
    // Preserve per-protocol arrays and also build a flattened Members array
    nlohmann::json members = nlohmann::json::array();
    for (const char* type : {"KVM", "WEB", "SSH", "VMEDIA", "REDFISH"})
    {
        if (sessionsJson.contains(type))
        {
            asyncResp->res.jsonValue[type] = sessionsJson[type];
            for (const auto& entry : sessionsJson[type])
            {
                members.push_back(entry);
            }
        }
    }
    asyncResp->res.jsonValue["Members"] = members;
    asyncResp->res.jsonValue["Members@odata.count"] = members.size();
<<<<<<< HEAD
}

inline void handleSessionCollectionMembersGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    asyncResp->res.jsonValue = getSessionCollectionMembers();
=======
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
}

inline void processAfterSessionCreation(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const crow::Request& req, const std::string& username,
    std::shared_ptr<persistent_data::UserSession>& session)
{
    asyncResp->res.addHeader("X-XSS-Protection", "1; mode=block");
    // When session is created by webui-vue give it session cookies as a
    // non-standard Redfish extension. This is needed for authentication for
    // WebSockets-based functionality.
    if (!req.getHeaderValue("X-Requested-With").empty())
    {
        bmcweb::setSessionCookies(asyncResp->res, *session);
    }
    else
    {
        asyncResp->res.addHeader("X-Auth-Token", session->sessionToken);
    }
    asyncResp->res.addHeader(
        "Location", "/redfish/v1/SessionService/Sessions/" + session->uniqueId);
    if (session->isConfigureSelfOnly)
    {
        asyncResp->res.result(boost::beast::http::status::forbidden);
        boost::urls::url url = boost::urls::format(
            "/redfish/v1/AccountService/Accounts/{}", session->username);
        messages::addMessageToJsonRoot(asyncResp->res.jsonValue,
                                       messages::passwordChangeRequired(url));
        return;
    }
    asyncResp->res.result(boost::beast::http::status::created);
    session->AMIsessionType = "Redfish";
    std::string ipStr =
        redfish::ip_util::extractIPv4FromMappedIPv6(req.serverIPAddress);
    crow::getUserInfo(asyncResp, username, session, req.serverIPAddress,
                      [asyncResp, session, ipStr]() {
                          fillSessionObject(asyncResp, *session, ipStr);
                      });
}

inline void handleSessionCollectionPost(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    std::string username;
    std::string password;
    std::optional<std::string> clientId;
    std::optional<std::string> token;
    if (!json_util::readJsonPatch( //
            req, asyncResp->res,   //
            "UserName", username,  //
            "Password", password,  //
            "Token", token,        //
            "Context", clientId    //
            ))
    {
        return;
    }
    if (password.empty() || username.empty() ||
        asyncResp->res.result() != boost::beast::http::status::ok)
    {
        if (username.empty())
        {
            messages::resourceAtUriUnauthorized(asyncResp->res, req.url(),
                                                "Invalid username ");
        }

        if (password.empty())
        {
            messages::resourceAtUriUnauthorized(asyncResp->res, req.url(),
                                                "Invalid Password ");
        }

        return;
    }

    int pamrc = pamAuthenticateUser(username, password, token, req.ipAddress);
    bool isConfigureSelfOnly = pamrc == PAM_NEW_AUTHTOK_REQD;
    if ((pamrc != PAM_SUCCESS) && !isConfigureSelfOnly)
    {
        messages::resourceAtUriUnauthorized(asyncResp->res, req.url(),
                                            "Invalid username or password");
        return;
    }

    // User is authenticated - create session
    std::shared_ptr<persistent_data::UserSession> session =
        persistent_data::SessionStore::getInstance().generateUserSession(
            username, req.ipAddress, clientId,
            persistent_data::SessionType::Session, isConfigureSelfOnly,
            "Redfish");
    bool maxSessionReached =
        persistent_data::SessionStore::getInstance().getRedfishSessionReached();
    if (session == nullptr && maxSessionReached == true)
    {
        messages::sessionLimitExceeded(asyncResp->res);
        return;
    }
    else if (session == nullptr)
    {
        messages::internalError(asyncResp->res);
        return;
    }
    processAfterSessionCreation(asyncResp, req, username, session);
}

inline void handleSessionServiceHead(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/SessionService/SessionService.json>; rel=describedby");
}

inline void getSessionServiceInfo(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/SessionService/SessionService.json>; rel=describedby");

    asyncResp->res.jsonValue["@odata.type"] =
        json_util::odataType("SessionService");
    asyncResp->res.jsonValue["@odata.id"] = "/redfish/v1/SessionService";
    asyncResp->res.jsonValue["Name"] = "Session Service";
    asyncResp->res.jsonValue["Id"] = "SessionService";
    asyncResp->res.jsonValue["Description"] = "Session Service";
    // asyncResp->res.jsonValue["SessionTimeout"] =
    //     persistent_data::SessionStore::getInstance().getTimeoutInSeconds();
    asyncResp->res.jsonValue["ServiceEnabled"] = true;
#if !defined(ONETREE_RM)
    asyncResp->res.jsonValue["Oem"]["Ami"]["KvmMaxSession"] =
        persistent_data::SessionStore::getInstance().loadMaxSession(
            "start-ipkvm");
    asyncResp->res.jsonValue["Oem"]["Ami"]["VmMaxSession"] =
        persistent_data::SessionStore::getInstance().loadMaxSession(
            "xyz.openbmc_project.VirtualMedia");
#endif
    asyncResp->res.jsonValue["Oem"]["Ami"]["SshMaxSession"] =
        persistent_data::SessionStore::getInstance().loadMaxSession("dropbear");
    asyncResp->res.jsonValue["Oem"]["Ami"]["WebMaxSession"] =
        persistent_data::SessionStore::getInstance().loadMaxSession("web");
    asyncResp->res.jsonValue["Oem"]["Ami"]["RedfishMaxSession"] =
        persistent_data::SessionStore::getInstance().loadMaxSession("redfish");

    asyncResp->res.jsonValue["Sessions"]["@odata.id"] =
        "/redfish/v1/SessionService/Sessions";
    asyncResp->res.jsonValue["Oem"]["Ami"]["ActiveSessions"] = {
        {"@odata.id", "/redfish/v1/SessionService/Oem/Ami/ActiveSessions"}};
    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code ec,
                    const std::variant<uint64_t>& value) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG("failed to get property Value  ", ec);
                return;
            }

            const uint64_t* s = std::get_if<uint64_t>(&value);
            asyncResp->res.jsonValue["SessionTimeout"] = *s;
        },
        "xyz.openbmc_project.Control.Service.Manager",
        "/xyz/openbmc_project/control/service/bmcweb",
        "org.freedesktop.DBus.Properties", "Get",
        "xyz.openbmc_project.Control.Service.Attributes", "SessionTimeOut");

    uint16_t bmcwebPort = getBmcwebPort();
    if (bmcwebPort)
    {
        asyncResp->res.jsonValue["Oem"]["Ami"]["BMCwebPort"] = bmcwebPort;
    }
    else
    {
        BMCWEB_LOG_DEBUG("failed to get property Value");
        return;
    }

#if !defined(ONETREE_RM)
    requestKvmSessionServiceValue(
        asyncResp, "start_2dipkvm",
        "xyz.openbmc_project.Control.Service.Attributes", "SessionTimeOut",
        "KVMSessionTimeout");
    requestKvmSessionServiceValue(
        asyncResp, "start_2dipkvm",
        "xyz.openbmc_project.Control.Service.SocketAttributes", "Port",
        "KVMPort");
    if (system_utils::isDualHostEnabled())
    {
        requestKvmSessionServiceValue(
            asyncResp, "start_2dipkvm1",
            "xyz.openbmc_project.Control.Service.Attributes", "SessionTimeOut",
            "KVMSessionTimeout1");
        requestKvmSessionServiceValue(
            asyncResp, "start_2dipkvm1",
            "xyz.openbmc_project.Control.Service.SocketAttributes", "Port",
            "KVMPort1");
        requestKvmSessionServiceValue(
            asyncResp, "start_2dipkvm1",
            "xyz.openbmc_project.Control.Service.Attributes", "MaxSession",
            "KvmMaxSession1");
        requestKvmSessionServiceValue(
            asyncResp, "xyz_2eopenbmc_project_2eVirtualMedia1",
            "xyz.openbmc_project.Control.Service.Attributes", "MaxSession",
            "VmMaxSession1");
    }
#endif
}

inline void handleSessionServiceGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)

{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    getSessionServiceInfo(asyncResp);
}

inline void handleSessionServicePatch(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    std::optional<uint64_t> sessionTimeout;
    std::optional<nlohmann::json> oem;
    if (!json_util::readJsonPatch(            //
            req, asyncResp->res,              //
            "SessionTimeout", sessionTimeout, //
            "Oem", oem                        //
            ))
    {
        return;
    }

    if (sessionTimeout)
    {
        // The minimum & maximum allowed values for session timeout
        // are kMinSessionTimeoutSeconds and kMaxSessionTimeoutSeconds
        // respectively as per the
        // session service schema mentioned at
        // https://redfish.dmtf.org/schemas/v1/SessionService.v1_1_7.json

        if ((*sessionTimeout <= kMaxSessionTimeoutSeconds) &&
            (*sessionTimeout >= kMinSessionTimeoutSeconds))
        {
            crow::connections::systemBus->async_method_call(
                [asyncResp,
                 sessionTimeout](const boost::system::error_code ec) {
                    if (ec)
                    {
                        messages::internalError(asyncResp->res);
                        return;
                    }
                    getSessionServiceInfo(asyncResp);
                },
                "xyz.openbmc_project.Control.Service.Manager",
                "/xyz/openbmc_project/control/service/bmcweb",
                "org.freedesktop.DBus.Properties", "Set",
                "xyz.openbmc_project.Control.Service.Attributes",
                "SessionTimeOut", std::variant<uint64_t>(*sessionTimeout));
        }
        else
        {
            messages::propertyValueOutOfRange(asyncResp->res, *sessionTimeout,
                                              "SessionTimeout");
        }
    }

    if (oem)
    {
        std::optional<nlohmann::json> ami;

        if (!json_util::readJson(     //
                *oem, asyncResp->res, //
                "Ami", ami            //
                ))
        {
            return;
        }
        if (ami)
        {
            std::optional<uint64_t> kvmSessionTimeout;
            std::optional<uint64_t> kvmSessionTimeout1;
            std::optional<uint16_t> bmcwebPort;
            std::optional<uint16_t> kvmPort;
<<<<<<< HEAD
=======
            std::optional<uint16_t> kvmPort1;
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
            std::optional<uint16_t> redfishMaxSession;
            std::optional<uint16_t> kvmMaxSession;
            if (!json_util::readJson(
                    *ami, asyncResp->res, "KVMSessionTimeout",
<<<<<<< HEAD
                    kvmSessionTimeout, "BMCwebPort", bmcwebPort, "KVMPort",
                    kvmPort, "RedfishMaxSession", redfishMaxSession,
=======
                    kvmSessionTimeout, "KVMSessionTimeout1", kvmSessionTimeout1,
                    "BMCwebPort", bmcwebPort, "KVMPort", kvmPort, "KVMPort1",
                    kvmPort1, "RedfishMaxSession", redfishMaxSession,
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
                    "KvmMaxSession", kvmMaxSession))
            {
                return;
            }
            if (redfishMaxSession)
            {
                messages::propertyNotWritable(asyncResp->res,
                                              "RedfishMaxSession");
                return;
            }
            if (kvmMaxSession)
            {
                messages::propertyNotWritable(asyncResp->res, "KvmMaxSession");
                return;
            }
<<<<<<< HEAD
=======

            const bool dualHostEnabled = system_utils::isDualHostEnabled();
            if (!dualHostEnabled)
            {
                if (kvmSessionTimeout1)
                {
                    messages::propertyUnknown(asyncResp->res,
                                              "KVMSessionTimeout1");
                    return;
                }
                if (kvmPort1)
                {
                    messages::propertyUnknown(asyncResp->res, "KVMPort1");
                    return;
                }
            }
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8

            if (kvmSessionTimeout)
            {
                if ((*kvmSessionTimeout <= kMaxSessionTimeoutSeconds) &&
                    (*kvmSessionTimeout >= kMinSessionTimeoutSeconds))
                {
                    setControlServiceProperty(
                        asyncResp, "start_2dipkvm",
                        "xyz.openbmc_project.Control.Service.Attributes",
                        "SessionTimeOut", *kvmSessionTimeout);
                }
                else
                {
                    messages::propertyValueNotInList(
                        asyncResp->res, std::to_string(*kvmSessionTimeout),
                        "KVMSessionTimeout");
                }
            }

            if (kvmSessionTimeout1)
            {
                if ((*kvmSessionTimeout1 <= kMaxSessionTimeoutSeconds) &&
                    (*kvmSessionTimeout1 >= kMinSessionTimeoutSeconds))
                {
                    setControlServiceProperty(
                        asyncResp, "start_2dipkvm1",
                        "xyz.openbmc_project.Control.Service.Attributes",
                        "SessionTimeOut", *kvmSessionTimeout1);
                }
                else
                {
                    messages::propertyValueNotInList(
                        asyncResp->res, std::to_string(*kvmSessionTimeout1),
                        "KVMSessionTimeout1");
                }
            }

            if (bmcwebPort)
            {
                if (isKvmPortConflict(*bmcwebPort))
                {
                    messages::propertyValueConflict(asyncResp->res,
                                                    "BMCwebPort", "KVMPort");
                    return;
                }

                setControlServiceProperty(
                    asyncResp, "bmcweb",
                    "xyz.openbmc_project.Control.Service.SocketAttributes",
                    "Port", *bmcwebPort);
            }

            if (kvmPort)
            {
                uint16_t bmcweb_Port = getBmcwebPort();
                if (kvmPort != bmcweb_Port)
                {
                    setControlServiceProperty(
                        asyncResp, "start_2dipkvm",
                        "xyz.openbmc_project.Control.Service.SocketAttributes",
                        "Port", *kvmPort);
                }
                else
                {
                    messages::propertyValueConflict(asyncResp->res, "KVMPort",
                                                    "BMCwebPort");
                    return;
                }
            }

            if (kvmPort1)
            {
                uint16_t bmcweb_Port = getBmcwebPort();
                if (*kvmPort1 != bmcweb_Port)
                {
                    setControlServiceProperty(
                        asyncResp, "start_2dipkvm1",
                        "xyz.openbmc_project.Control.Service.SocketAttributes",
                        "Port", *kvmPort1);
                }
                else
                {
                    messages::propertyValueConflict(asyncResp->res, "KVMPort1",
                                                    "BMCwebPort");
                    return;
                }
            }
        }
    }
}

inline void requestRoutesSession(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/SessionService/Sessions/<str>/")
        .privileges(redfish::privileges::headSession)
        .methods(boost::beast::http::verb::head)(
            std::bind_front(handleSessionHead, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/SessionService/Sessions/<str>/")
        .privileges(redfish::privileges::getSession)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleSessionGet, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/SessionService/Sessions/<str>/")
        .privileges(redfish::privileges::deleteSession)
        .methods(boost::beast::http::verb::delete_)(
            std::bind_front(handleSessionDelete, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/SessionService/Sessions/<str>/")
        .methods(boost::beast::http::verb::post,
                 boost::beast::http::verb::patch,
                 boost::beast::http::verb::put)(
            [&app](const crow::Request& req,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                   const std::string& sessionId) {
                membersResponse result =
                    membersResponsePost(req, asyncResp, sessionId);
                if (result == membersResponse::postAllowed)
                {
                    handleSessionCollectionPost(app, req, asyncResp);
                    return;
                }
                else if (result == membersResponse::postNotAllowed)
                {
                    return;
                }
                if (sessionId.find('_') != std::string::npos)
                {
                    int SessId = 0;
                    if (!parseSessionId(sessionId, SessId))
                    {
                        messages::resourceNotFound(asyncResp->res, "Session",
                                                   sessionId);
                        return;
                    }
                    bool found = false;

                    // Fetching sessionType with sessionId
                    for (size_t i = 0; i < SessionInterfaces.size(); ++i)
                    {
                        propertyValue data = getSessiondata(
                            SessionInterfaces[i], SessionProperties[i]);
                        if (std::holds_alternative<sessionRet>(data))
                        {
                            sessionRet& vec = std::get<sessionRet>(data);
                            for (const auto& tuple : vec)
                            {
                                uint8_t id = std::get<0>(tuple);
                                std::string userName = std::get<2>(tuple);

                                if (SessId == id)
                                {
                                    // Verify session ownership or
                                    // ConfigureUsers privilege
                                    if (!validateSessionAccess(asyncResp, req,
                                                               userName))
                                    {
                                        return;
                                    }

                                    found = true;
                                    break;
                                }
                            }
                        }
                        if (found)
                        {
                            asyncResp->res.addHeader("Allow",
                                                     "GET, HEAD, DELETE");
                            messages::operationNotAllowed(asyncResp->res);
                            return;
                        }
                    }
                }
                messages::resourceNotFound(asyncResp->res, "Session",
                                           sessionId);
            });

    BMCWEB_ROUTE(app, "/redfish/v1/SessionService/Sessions/")
        .privileges(redfish::privileges::headSessionCollection)
        .methods(boost::beast::http::verb::head)(
            std::bind_front(handleSessionCollectionHead, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/SessionService/Sessions/")
        .privileges(redfish::privileges::getSessionCollection)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleSessionCollectionGet, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/SessionService/Oem/Ami/ActiveSessions/")
        .privileges(redfish::privileges::getActiveSessionCollection)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleActiveSessionCollectionGet, std::ref(app)));

    // Note, the next two routes technically don't match the privilege
    // registry given the way login mechanisms work.  The base privilege
    // registry lists this endpoint as requiring login privilege, but
    // because this is the endpoint responsible for giving the login
    // privilege, and it is itself its own route, it needs to not require
    // Login
    BMCWEB_ROUTE(app, "/redfish/v1/SessionService/Sessions/")
        .privileges({})
        .methods(boost::beast::http::verb::post)(
            std::bind_front(handleSessionCollectionPost, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/SessionService/")
        .privileges(redfish::privileges::headSessionService)
        .methods(boost::beast::http::verb::head)(
            std::bind_front(handleSessionServiceHead, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/SessionService/")
        .privileges(redfish::privileges::getSessionService)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleSessionServiceGet, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/SessionService/")
        .privileges(redfish::privileges::patchSessionService)
        .methods(boost::beast::http::verb::patch)(
            std::bind_front(handleSessionServicePatch, std::ref(app)));
}

} // namespace redfish
