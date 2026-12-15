// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once

#include "app.hpp"
#include "async_resp.hpp"
#include "dbus_utility.hpp"
#include "query.hpp"
#include "registries/privilege_registry.hpp"
#include "utils/dbus_utils.hpp"
#include "utils/json_utils.hpp"

#include <boost/beast/http/status.hpp>
#include <boost/system/error_code.hpp>
#include <boost/url/format.hpp>
#include <sdbusplus/asio/property.hpp>
#include <sdbusplus/unpack_properties.hpp>

#include <memory>
#include <optional>
#include <string>

namespace redfish
{
namespace est
{
constexpr const char* service = "xyz.openbmc_project.EST.Config";
constexpr const char* objectPath = "/xyz/openbmc_project/est/config";
constexpr const char* configIntf = "xyz.openbmc_project.EST.Config";
constexpr const char* enrollId = "EST";

constexpr const char* collectionUri =
    "/redfish/v1/CertificateService/CertificateEnrollments";
constexpr const char* memberUri =
    "/redfish/v1/CertificateService/CertificateEnrollments/EST";
} // namespace est

inline void handleCertificateEnrollmentCollectionGet(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    asyncResp->res.jsonValue["@odata.id"] = est::collectionUri;
    asyncResp->res.jsonValue["@odata.type"] =
        json_util::odataType("CertificateEnrollmentCollection");
    asyncResp->res.jsonValue["Name"] = "Certificate Enrollment Collection";
    asyncResp->res.jsonValue["Description"] =
        "A Collection of Certificate Enrollment instances";

    nlohmann::json::array_t members;
    nlohmann::json::object_t member;
    member["@odata.id"] = est::memberUri;
    members.emplace_back(std::move(member));
    asyncResp->res.jsonValue["Members@odata.count"] = members.size();
    asyncResp->res.jsonValue["Members"] = std::move(members);
}

inline void handleCertificateEnrollmentGet(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& enrollmentId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    if (enrollmentId != est::enrollId)
    {
        messages::resourceNotFound(asyncResp->res, "CertificateEnrollment",
                                   enrollmentId);
        return;
    }

    sdbusplus::asio::getAllProperties(
        *crow::connections::systemBus, est::service, est::objectPath,
        est::configIntf,
        [asyncResp](const boost::system::error_code& ec,
                    const dbus::utility::DBusPropertiesMap& properties) {
            if (ec)
            {
                BMCWEB_LOG_ERROR("EST config getAllProperties failed: {}", ec);
                messages::internalError(asyncResp->res);
                return;
            }

            const bool* enabled = nullptr;
            const std::string* server = nullptr;
            const std::string* port = nullptr;
            const std::string* user = nullptr;

            const bool success = sdbusplus::unpackPropertiesNoThrow(
                dbus_utils::UnpackErrorPrinter(), properties, "Enabled",
                enabled, "Server", server, "Port", port, "User", user);
            if (!success)
            {
                messages::internalError(asyncResp->res);
                return;
            }

            asyncResp->res.jsonValue["@odata.id"] = est::memberUri;
            asyncResp->res.jsonValue["@odata.type"] =
                "#AmiCertificateEnrollment.v1_0_0."
                "AmiCertificateEnrollmentResource";
            asyncResp->res.jsonValue["Id"] = est::enrollId;
            asyncResp->res.jsonValue["Name"] = "EST Certificate Enrollment";
            asyncResp->res.jsonValue["Description"] =
                "Automatic HTTPS certificate enrollment over EST";
            // EST is not a DMTF-standard EnrollmentProtocolType value; reuse
            // the standard "OEM" enum value rather than defining a new one.
            asyncResp->res.jsonValue["EnrollmentType"] = "OEM";

            if (enabled != nullptr)
            {
                asyncResp->res.jsonValue["Enabled"] = *enabled;
            }

            if (server != nullptr)
            {
                asyncResp->res.jsonValue["Server"] = *server;
            }
            if (port != nullptr)
            {
                asyncResp->res.jsonValue["Port"] = *port;
            }

            if (user != nullptr)
            {
                asyncResp->res.jsonValue["Username"] = *user;
            }

            // This feature installs the enrolled certificate into the BMC
            // HTTPS service only; Truststore/LDAP are not supported.
            asyncResp->res.jsonValue["Links"]["EnrolledCertificateLocation"]
                                    ["@odata.id"] = boost::urls::format(
                "/redfish/v1/Managers/{}/NetworkProtocol/HTTPS/Certificates",
                BMCWEB_REDFISH_MANAGER_URI_NAME);

            asyncResp->res.jsonValue["Actions"]["Oem"]
                                    ["#AmiCertificateEnrollment.TriggerEnroll"]
                                    ["target"] =
                std::string(est::memberUri) +
                "/Actions/Oem/AmiCertificateEnrollment.TriggerEnroll";
        });
}

inline void handleCertificateEnrollmentPatch(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& enrollmentId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    if (enrollmentId != est::enrollId)
    {
        messages::resourceNotFound(asyncResp->res, "CertificateEnrollment",
                                   enrollmentId);
        return;
    }

    bool enabled = false;
    std::string server;
    std::string port;
    std::string username;
    std::string password;

    if (!json_util::readJsonPatch( //
            req, asyncResp->res,   //
            "Enabled", enabled,    //
            "Server", server,      //
            "Port", port,          //
            "Username", username,  //
            "Password", password)) //
    {
        return;
    }

    bool invalid = false;
    if (server.empty())
    {
        messages::propertyValueIncorrect(asyncResp->res, "Server", server);
        invalid = true;
    }
    if (port.empty())
    {
        messages::propertyValueIncorrect(asyncResp->res, "Port", port);
        invalid = true;
    }
    if (invalid)
    {
        return;
    }

    auto setProp = [asyncResp](const std::string& name, const auto& value) {
        sdbusplus::asio::setProperty(
            *crow::connections::systemBus, est::service, est::objectPath,
            est::configIntf, name, value,
            [asyncResp, name](const boost::system::error_code& ec) {
                if (ec)
                {
                    BMCWEB_LOG_ERROR("EST config set {} failed: {}", name, ec);
                    messages::internalError(asyncResp->res);
                }
            });
    };

    setProp("Enabled", enabled);
    setProp("Server", server);
    setProp("Port", port);
    setProp("User", username);
    setProp("Password", password);
}

inline void handleCertificateEnrollmentRenew(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& enrollmentId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    if (enrollmentId != est::enrollId)
    {
        messages::resourceNotFound(asyncResp->res, "CertificateEnrollment",
                                   enrollmentId);
        return;
    }

    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code& ec) {
            if (ec)
            {
                BMCWEB_LOG_ERROR("EST TriggerEnroll failed: {}", ec);
                messages::internalError(asyncResp->res);
                return;
            }
            asyncResp->res.result(boost::beast::http::status::no_content);
        },
        est::service, est::objectPath, est::configIntf, "TriggerEnroll");
}

inline void requestRoutesCertificateEnrollment(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/CertificateService/CertificateEnrollments/")
        .privileges(redfish::privileges::getCertificateService)
        .methods(boost::beast::http::verb::get)(std::bind_front(
            handleCertificateEnrollmentCollectionGet, std::ref(app)));

    BMCWEB_ROUTE(app,
                 "/redfish/v1/CertificateService/CertificateEnrollments/<str>/")
        .privileges(redfish::privileges::getCertificateService)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleCertificateEnrollmentGet, std::ref(app)));

    BMCWEB_ROUTE(app,
                 "/redfish/v1/CertificateService/CertificateEnrollments/<str>/")
        .privileges(redfish::privileges::postCertificateService)
        .methods(boost::beast::http::verb::patch)(
            std::bind_front(handleCertificateEnrollmentPatch, std::ref(app)));

    BMCWEB_ROUTE(
        app,
        "/redfish/v1/CertificateService/CertificateEnrollments/<str>/Actions/Oem/AmiCertificateEnrollment.TriggerEnroll/")
        .privileges(redfish::privileges::postCertificateService)
        .methods(boost::beast::http::verb::post)(
            std::bind_front(handleCertificateEnrollmentRenew, std::ref(app)));
}

} // namespace redfish
