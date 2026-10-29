// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
// SPDX-FileCopyrightText: Copyright 2020 Intel Corporation
#pragma once
#include "account_service.hpp"
#include "app.hpp"
#include "async_resp.hpp"
#include "dbus_utility.hpp"
#include "error_messages.hpp"
#include "event_service_manager.hpp"
#include "event_service_store.hpp"
#include "generated/enums/event_destination.hpp"
#include "http/utility.hpp"
#include "http_request.hpp"
#include "io_context_singleton.hpp"
#include "logging.hpp"
#include "multipart_parser.hpp"
#include "query.hpp"
#include "registries.hpp"
#include "registries/privilege_registry.hpp"
#include "snmp_trap_event_clients.hpp"
#include "subscription.hpp"
#include "utils/json_utils.hpp"
#include "utils/ssl_cert_utils.hpp"

#include <asm-generic/errno.h>
#include <stdlib.h>

#include <boost/beast/http/status.hpp>
#include <boost/beast/http/verb.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>
#include <boost/url/format.hpp>
#include <boost/url/parse.hpp>
#include <boost/url/url.hpp>
#include <sdbusplus/message/native_types.hpp>
#include <sdbusplus/unpack_properties.hpp>
#include <utils/dbus_utils.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <ranges>
#include <string>
#include <utility>
#include <vector>

namespace redfish
{

static constexpr const std::array<const char*, 2> supportedEvtFormatTypes = {
    eventFormatType, metricReportFormatType};
static constexpr const std::array<const char*, 4> supportedRegPrefixes = {
    "Base", "OpenBMC", "TaskEvent", "HeartbeatEvent"};
static constexpr const std::array<const char*, 3> supportedRetryPolicies = {
    "TerminateAfterRetries", "SuspendRetries", "RetryForever"};

static constexpr const std::array<const char*, 2> supportedResourceTypes = {
    "Task", "Heartbeat"};

// SMTP TSL Support

/* Primary SSL Support Keys */
std::string primaryCacertFileName = "primary_cacert.pem";
std::string primaryServerCRTFileName = "primary_server.crt";
std::string primaryServerKeyFileName = "primary_server.key";
namespace fs = std::filesystem;
fs::path certsPath = "/etc/ssl/certs/";
fs::path privatePath = "/etc/ssl/private/";

fs::path primaryCACERTFilePath = certsPath / primaryCacertFileName;
fs::path primaryServerCRTFilePath = certsPath / primaryServerCRTFileName;
fs::path primaryserverKeyFilePath = privatePath / primaryServerKeyFileName;

std::string sslPrimaryCACERTFile(primaryCACERTFilePath);
std::string sslPrimaryServerCRTFile(primaryServerCRTFilePath);
std::string sslPrimaryServerKeyFile(primaryserverKeyFilePath);

/* Secondary SSL Support Keys */

std::string secondaryCacertFileName = "secondary_cacert.pem";
std::string secondaryServerCRTFileName = "secondary_server.crt";
std::string secondaryServerKeyFileName = "secondary_server.key";

fs::path secodaryCACERTFilePath = certsPath / secondaryCacertFileName;
fs::path secodaryServerCRTFilePath = certsPath / secondaryServerCRTFileName;
fs::path secodaryServerKeyFilePath = privatePath / secondaryServerKeyFileName;

std::string sslSecondaryCACERTFile(secodaryCACERTFilePath);
std::string sslSecondaryServerCRTFile(secodaryServerCRTFilePath);
std::string sslSecondaryServerKeyFile(secodaryServerKeyFilePath);

std::string SSLFileName("");

constexpr const char* snmpProtocolSevrice = "xyz.openbmc_project.Snmp.Conf";
constexpr const char* snmpProtocolObject =
    "/xyz/openbmc_project/snmp/SnmpUtils";
constexpr const char* snmpProtocolInterface =
    "xyz.openbmc_project.Snmp.SnmpUtils";
constexpr const char* snmpProtocolProp = "SnmpTrapStatus";

/* Flag for successfully setting SNMP property */
bool anySuccess = false;
bool anyFailure = false;

/*smtp interface*/
std::string interfacePrimary = "xyz.openbmc_project.mail.alert.primary";
std::string interfaceSecondary = "xyz.openbmc_project.mail.alert.secondary";

size_t snmpCompletedOperations = 0;

/* Holds SMTP configuration parameters for patching.*/
struct SmtpPatchParams
{
    std::optional<bool> authentication;
    std::optional<bool> enable;
    std::optional<std::string> host;
    std::optional<std::string> password;
    std::optional<uint16_t> port;
    std::optional<std::vector<std::string>> recipient;
    std::optional<std::string> sender;
    std::optional<bool> tlsenable;
    std::optional<std::string> username;
    std::optional<bool> oauth;
    std::optional<std::string> accessToken;

    bool hasValue() const
    {
        return authentication.has_value() || enable.has_value() ||
               host.has_value() || password.has_value() || port.has_value() ||
               recipient.has_value() || sender.has_value() ||
               tlsenable.has_value() || username.has_value() ||
               oauth.has_value() || accessToken.has_value();
    }
};

using PropertyValue = std::variant<uint8_t, uint16_t, uint64_t, std::string,
                                   std::vector<std::string>, bool>;

const PropertyValue getSnmpProtocol()
{
    PropertyValue value;
    auto b = sdbusplus::bus::new_default_system();
    auto method = b.new_method_call(snmpProtocolSevrice, snmpProtocolObject,
                                    "org.freedesktop.DBus.Properties", "Get");
    method.append(snmpProtocolInterface, snmpProtocolProp);
    auto reply = b.call(method);
    reply.read(value);
    return value;
}

std::optional<std::map<uint8_t, std::string>> getChannelInterfaceMap()
{
    try
    {
        auto bus = sdbusplus::bus::new_default_system();
        auto method = bus.new_method_call(
            "xyz.openbmc_project.User.Manager", "/xyz/openbmc_project/user",
            "xyz.openbmc_project.User.AccountPolicy", "GetChannelInterfaceMap");

        auto reply = bus.call(method);
        std::map<uint8_t, std::string> channelMap;
        reply.read(channelMap);
        return channelMap;
    }
    catch (const std::exception& e)
    {
        BMCWEB_LOG_ERROR("GetChannelInterfaceMap failed: {}", e.what());
    }

    return std::nullopt;
}

std::optional<uint8_t> getChannelNumberFromInterface(
    const std::string& interfaceName)
{
    if (!interfaceName.starts_with("eth"))
    {
        return std::nullopt;
    }

    std::optional<std::map<uint8_t, std::string>> channelMap =
        getChannelInterfaceMap();
    if (!channelMap)
    {
        return std::nullopt;
    }

    for (const auto& [channelNum, mappedInterfaceName] : *channelMap)
    {
        if (mappedInterfaceName == interfaceName)
        {
            return channelNum;
        }
    }

    return std::nullopt;
}

inline std::optional<bool> runSnmpTrapTest(uint8_t channelNumber,
                                           uint8_t slotIndex)
{
    try
    {
        auto bus = sdbusplus::bus::new_default_system();
        auto method = bus.new_method_call(
            "xyz.openbmc_project.pef.alert.manager",
            "/xyz/openbmc_project/PefAlertManager",
            "xyz.openbmc_project.pef.SnmpTest", "TestDestination");

        BMCWEB_LOG_ERROR("runSnmpTrapTest: channelNumber={} slotIndex={}",
                         channelNumber, slotIndex);
        method.append(channelNumber, slotIndex);

        auto reply = bus.call(method);
        bool testResult = false;
        reply.read(testResult);
        BMCWEB_LOG_ERROR("runSnmpTrapTest: result={}", testResult);
        return testResult;
    }
    catch (const std::exception& e)
    {
        BMCWEB_LOG_ERROR("TestSNMP failed: {}", e.what());
        return std::nullopt;
    }
}

/**
 * @brief Retrieves SMTP configuration params
 *
 * @param[in] aResp  Shared pointer for generating response message.
 *
 * @return None.
 */
inline void getSmtpConfig(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                          std::string interfaces, std::string configuration)
{
    dbus::utility::getAllProperties(
        "xyz.openbmc_project.mail", "/xyz/openbmc_project/mail/alert",
        interfaces,
        [asyncResp, configuration](
            const boost::system::error_code& ec,
            const dbus::utility::DBusPropertiesMap& propertiesList) {
            if (ec)
            {
                BMCWEB_LOG_ERROR("GetSMTPconfig: Can't get "
                                 "alertMailIface ");
                messages::internalError(asyncResp->res);
                return;
            }

            BMCWEB_LOG_DEBUG("Got {}properties for SmtpConfig",
                             propertiesList.size());

            bool authentication = true;
            bool enable = true;
            const std::string* host = nullptr;
            const std::string* password = nullptr;
            const uint16_t* port = nullptr;
            const std::vector<std::string>* recipient = nullptr;
            const std::string* sender = nullptr;
            bool TLSEnable = true;
            const std::string* username = nullptr;
            bool oauth = false;
            const std::string* accessToken = nullptr;

            const bool success = sdbusplus::unpackPropertiesNoThrow(
                dbus_utils::UnpackErrorPrinter(), propertiesList,
                "Authentication", authentication, "Enable", enable, "Host",
                host, "Password", password, "Port", port, "Recipient",
                recipient, "Sender", sender, "TLSEnable", TLSEnable, "UserName",
                username, "Oauth", oauth, "accesstoken", accessToken);

            if (!success)
            {
                messages::internalError(asyncResp->res);
                return;
            }
            asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["@odata.type"] =
                "#AmiEventService.SMTP";
            asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"][configuration]
                                    ["Authentication"] = authentication;

            asyncResp->res
                .jsonValue["Oem"]["Ami"]["SMTP"][configuration]["Enable"] =
                enable;

            if (host != nullptr)
            {
                asyncResp->res
                    .jsonValue["Oem"]["Ami"]["SMTP"][configuration]["Host"] =
                    *host;
            }
            if (username != nullptr)
            {
                asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"][configuration]
                                        ["UserName"] = *username;
            }
            if (password != nullptr)
            {
                asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"][configuration]
                                        ["Password"] = *password;
            }

            if (port != nullptr)
            {
                asyncResp->res
                    .jsonValue["Oem"]["Ami"]["SMTP"][configuration]["Port"] =
                    *port;
            }
            if (recipient != nullptr)
            {
                asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"][configuration]
                                        ["Recipient"] = *recipient;
            }
            if (sender != nullptr)
            {
                asyncResp->res
                    .jsonValue["Oem"]["Ami"]["SMTP"][configuration]["Sender"] =
                    *sender;
            }

            asyncResp->res
                .jsonValue["Oem"]["Ami"]["SMTP"][configuration]["TLSEnable"] =
                TLSEnable;

            asyncResp->res
                .jsonValue["Oem"]["Ami"]["SMTP"][configuration]["OAUTH"] =
                oauth;

            if (accessToken != nullptr)
            {
                asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"][configuration]
                                        ["AccessToken"] = *accessToken;
            }
        });
}

inline void getSmtpSSLCertificates(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    bool isPrimaryCACERT = true;
    bool isPrimaryServerKey = true;
    bool isPrimaryServerCRT = true;
    bool isSecondrayCACERT = true;
    bool isSecondrayServerKey = true;
    bool isSecondrayServerCRT = true;

    /* Primary SSL */

    std::cerr << "SSL Primary CACERT Context file= "
              << sslPrimaryCACERTFile.c_str() << "\n";
    std::cerr << "SSL Primary CRT Context file= "
              << sslPrimaryServerCRTFile.c_str() << "\n";
    std::cerr << "SSL Primary Key Context file= "
              << sslPrimaryServerKeyFile.c_str() << "\n";

    isPrimaryCACERT =
        redfish::ensureOpensslKeyPresentAndValid(sslPrimaryCACERTFile);
    asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["PrimaryConfiguration"]
                            ["isCACERTExist"] = isPrimaryCACERT;
    isPrimaryServerCRT =
        redfish::ensureOpensslKeyPresentAndValid(sslPrimaryServerCRTFile);

    asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["PrimaryConfiguration"]
                            ["isServerCRTExist"] = isPrimaryServerCRT;
    isPrimaryServerKey =
        redfish::ensureOpensslKeyPresentAndValid(sslPrimaryServerKeyFile);

    asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["PrimaryConfiguration"]
                            ["isServerKeyExist"] = isPrimaryServerKey;

    if (isPrimaryCACERT)
    {
        std::string primaryCACERTModifiedDate =
            redfish::modifiedDateTime(sslPrimaryCACERTFile);

        std::cerr << "Modified date and time for Primary CACERT "
                  << primaryCACERTModifiedDate << "\n";

        asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["PrimaryConfiguration"]
                                ["primaryCACERTModifiedDate"] =
            primaryCACERTModifiedDate;
    }
    if (isPrimaryServerCRT)
    {
        std::string primaryCACERTModifiedDate =
            redfish::modifiedDateTime(sslPrimaryServerCRTFile);

        std::cerr << "Modified date and time for Primary CACERT "
                  << primaryCACERTModifiedDate << "\n";

        asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["PrimaryConfiguration"]
                                ["primaryserverCRTModifiedDate"] =
            primaryCACERTModifiedDate;
    }
    if (isPrimaryServerKey)
    {
        std::string primaryCACERTModifiedDate =
            redfish::modifiedDateTime(sslPrimaryServerKeyFile);

        std::cerr << "Modified date and time for Primary CACERT "
                  << primaryCACERTModifiedDate << "\n";

        asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["PrimaryConfiguration"]
                                ["primaryServerKeyModifiedDate"] =
            primaryCACERTModifiedDate;
    }

    /* Secondary SSL */

    std::cerr << "SSL Secondary CACERT Context file= "
              << sslSecondaryCACERTFile.c_str() << "\n";
    std::cerr << "SSL Secondary CRT Context file= "
              << sslSecondaryServerCRTFile.c_str() << "\n";
    std::cerr << "SSL Secondary Key Context file= "
              << sslSecondaryServerKeyFile.c_str() << "\n";

    isSecondrayCACERT =
        redfish::ensureOpensslKeyPresentAndValid(sslSecondaryCACERTFile);
    asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["SecondaryConfiguration"]
                            ["isCACERTExist"] = isSecondrayCACERT;
    isSecondrayServerKey =
        redfish::ensureOpensslKeyPresentAndValid(sslSecondaryServerKeyFile);

    asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["SecondaryConfiguration"]
                            ["isServerKeyExist"] = isSecondrayServerKey;
    isSecondrayServerCRT =
        redfish::ensureOpensslKeyPresentAndValid(sslSecondaryServerCRTFile);

    asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["SecondaryConfiguration"]
                            ["isServerCRTExist"] = isSecondrayServerCRT;

    if (isSecondrayCACERT)
    {
        std::string modifiedDate =
            redfish::modifiedDateTime(sslSecondaryCACERTFile);

        std::cerr << "Modified date and time for Primary CACERT "
                  << modifiedDate << "\n";

        asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["SecondaryConfiguration"]
                                ["secondaryCACERTModifiedDate"] = modifiedDate;
    }
    if (isSecondrayServerCRT)
    {
        std::string modifiedDate =
            redfish::modifiedDateTime(sslSecondaryServerCRTFile);

        std::cerr << "Modified date and time for Primary CACERT "
                  << modifiedDate << "\n";

        asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["SecondaryConfiguration"]
                                ["secondaryserverCRTModifiedDate"] =
            modifiedDate;
    }
    if (isSecondrayServerKey)
    {
        std::string modifiedDate =
            redfish::modifiedDateTime(sslSecondaryServerKeyFile);

        std::cerr << "Modified date and time for Primary CACERT "
                  << modifiedDate << "\n";

        asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["SecondaryConfiguration"]
                                ["secondaryServerKeyModifiedDate"] =
            modifiedDate;
    }
}

inline void uploadSSLFile(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                          std::string_view body, const std::string& fileName)
{
    if (fileName == primaryCacertFileName)
    {
        std::filesystem::path path = primaryCACERTFilePath;
        std::ofstream out(path, std::ofstream::out | std::ofstream::binary |
                                    std::ofstream::trunc);
        out << body;
        out.close();
        std::cout << out.rdbuf();
        std::cerr << "Read SSl files " << out.rdbuf() << "\n";
        if (out.bad())
        {
            messages::internalError(asyncResp->res);
            return;
        }
        else
        {
            messages::success(asyncResp->res);
            return;
        }
    }
    else if (fileName == primaryServerCRTFileName)
    {
        std::filesystem::path path = primaryServerCRTFilePath;
        std::ofstream out(path, std::ofstream::out | std::ofstream::binary |
                                    std::ofstream::trunc);
        out << body;
        out.close();
        std::cout << out.rdbuf();
        std::cerr << "Read SSl files " << out.rdbuf() << "\n";
        if (out.bad())
        {
            messages::internalError(asyncResp->res);
            return;
        }
        else
        {
            messages::success(asyncResp->res);
            return;
        }
    }
    else if (fileName == primaryServerKeyFileName)
    {
        std::filesystem::path path = primaryserverKeyFilePath;
        std::ofstream out(path, std::ofstream::out | std::ofstream::binary |
                                    std::ofstream::trunc);
        out << body;
        out.close();
        std::cout << out.rdbuf();
        std::cerr << "Read SSl files " << out.rdbuf() << "\n";
        if (out.bad())
        {
            messages::internalError(asyncResp->res);
            return;
        }
        else
        {
            messages::success(asyncResp->res);
            return;
        }
    }
    else if (fileName == secondaryCacertFileName)
    {
        std::filesystem::path path = secodaryCACERTFilePath;
        std::ofstream out(path, std::ofstream::out | std::ofstream::binary |
                                    std::ofstream::trunc);
        out << body;
        out.close();
        std::cout << out.rdbuf();
        std::cerr << "Read SSl files " << out.rdbuf() << "\n";
        if (out.bad())
        {
            messages::internalError(asyncResp->res);
            return;
        }
        else
        {
            messages::success(asyncResp->res);
            return;
        }
    }
    else if (fileName == secondaryServerCRTFileName)
    {
        std::filesystem::path path = secodaryServerCRTFilePath;
        std::ofstream out(path, std::ofstream::out | std::ofstream::binary |
                                    std::ofstream::trunc);
        out << body;
        out.close();
        std::cout << out.rdbuf();
        std::cerr << "Read SSl files " << out.rdbuf() << "\n";
        if (out.bad())
        {
            messages::internalError(asyncResp->res);
            return;
        }
        else
        {
            messages::success(asyncResp->res);
            return;
        }
    }
    else if (fileName == secondaryServerKeyFileName)
    {
        std::filesystem::path path = secodaryServerKeyFilePath;
        std::ofstream out(path, std::ofstream::out | std::ofstream::binary |
                                    std::ofstream::trunc);
        out << body;
        out.close();
        std::cout << out.rdbuf();
        std::cerr << "Read SSl files " << out.rdbuf() << "\n";
        if (out.bad())
        {
            messages::internalError(asyncResp->res);
            return;
        }
        else
        {
            messages::success(asyncResp->res);
            return;
        }
    }
    else
    {
        messages::propertyValueEmpty(asyncResp->res,
                                     "SSL Key Certificate is not empty",
                                     "/etc/ssl/certs/");
    }
}

inline void readSSLContext(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                           const MultipartParser& parser,
                           const std::string& configurationType)
{
    const std::string* uploadData = nullptr;
    for (const FormPart& formpart : parser.mime_fields)
    {
        boost::beast::http::fields::const_iterator it =
            formpart.fields.find("Content-Disposition");
        if (it == formpart.fields.end())
        {
            BMCWEB_LOG_ERROR("Couldn't find Content-Disposition");
            return;
        }
        BMCWEB_LOG_INFO("Parsing value", it->value());

        // The construction parameters of param_list must start with `;`
        size_t index = it->value().find(';');
        BMCWEB_LOG_INFO("Parsing value", index);
        if (index == std::string::npos)
        {
            continue;
        }

        std::string partType;
        std::string partFileName;
        for (const auto& param :
             boost::beast::http::param_list{it->value().substr(index)})
        {
            if (param.first == "name")
            {
                partType = param.second;
            }
            else if (param.first == "filename")
            {
                partFileName = param.second;
            }
        }

        if (partType.empty() && partFileName.empty())
        {
            messages::propertyMissing(asyncResp->res,
                                      "SSL Certificate Type and File");
            return;
        }

        if (!partFileName.ends_with(".pem"))
        {
            messages::actionParameterValueFormatError(
                asyncResp->res, partFileName, "filename",
                "SSLCertificateUpload (allowed only .pem)");
            return;
        }

        if (partType == "CACERT")
        {
            if (!ssl_cert_utils::verifyCaCertificate(formpart.content))
            {
                messages::propertyValueIncorrect(asyncResp->res,
                                                 "CACertificate", partFileName);
                return;
            }
            SSLFileName = configurationType + "_cacert.pem";
        }
        else if (partType == "ServerCRT")
        {
            if (!ssl_cert_utils::verifyServerCertificate(formpart.content))
            {
                messages::propertyValueIncorrect(
                    asyncResp->res, "ServerCertificate", partFileName);
                return;
            }
            SSLFileName = configurationType + "_server.crt";
        }
        else if (partType == "ServerKey")
        {
            if (!ssl_cert_utils::verifyPrivateKey(formpart.content))
            {
                messages::propertyValueIncorrect(asyncResp->res, "ServerKey",
                                                 partFileName);
                return;
            }
            SSLFileName = configurationType + "_server.key";
        }
        else
        {
            messages::propertyValueIncorrect(
                asyncResp->res, partType,
                "Upload a valid " + partType +
                    " certificate (allowed only CACERT, ServerCRT and ServerKey)");
            return;
        }
        uploadData = &(formpart.content);
    }

    if (uploadData == nullptr)
    {
        messages::propertyMissing(asyncResp->res, "SSL Certificates Missing");
        return;
    }
    uploadSSLFile(asyncResp, *uploadData, SSLFileName);
}

inline void handleSSLCertificatePrimaryUploadAction(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    std::string_view contentType = req.getHeaderValue("Content-Type");
    BMCWEB_LOG_DEBUG("doPost: contentType= ", contentType);
    if (contentType.starts_with("multipart/form-data"))
    {
        MultipartParser parser;
        ParserError ec = parser.parse(req);
        if (ec != ParserError::PARSER_SUCCESS)
        {
            // handle error
            BMCWEB_LOG_ERROR("SSL Certificate parse failed, ec :",
                             static_cast<int>(ec));
            messages::internalError(asyncResp->res);
            return;
        }
        readSSLContext(asyncResp, parser, "primary");
    }
}

inline void handleSSLCertificateSecondaryUploadAction(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    std::string_view contentType = req.getHeaderValue("Content-Type");
    BMCWEB_LOG_DEBUG("doPost: contentType= ", contentType);
    if (contentType.starts_with("multipart/form-data"))
    {
        MultipartParser parser;
        ParserError ec = parser.parse(req);
        if (ec != ParserError::PARSER_SUCCESS)
        {
            // handle error
            BMCWEB_LOG_ERROR("SSL Certificate parse failed, ec :",
                             static_cast<int>(ec));
            messages::internalError(asyncResp->res);
            return;
        }
        readSSLContext(asyncResp, parser, "secondary");
    }
}

bool validateMsgId(std::string_view messageId)
{
    // MessageId Format supports two variants:
    // 1. 4 parts: <Registry>.<Major>.<Minor>.<MessageKey>
    //    Example: Base.1.19.Success
    // 2. 5 parts: <Registry>.<Major>.<Minor>.<Patch>.<MessageKey>
    //    Example: OpenBMC.0.5.0.ADDDCCorrectable

    // Parse efficiently using string_view to avoid allocations
    std::array<std::string_view, 5> fields;
    size_t fieldCount = 0;
    size_t start = 0;

    for (size_t i = 0; i < messageId.size() && fieldCount < 5; ++i)
    {
        if (messageId[i] == '.')
        {
            fields[fieldCount++] = messageId.substr(start, i - start);
            start = i + 1;
        }
    }

    // Add the last field
    if (fieldCount < 5 && start < messageId.size())
    {
        fields[fieldCount++] = messageId.substr(start);
    }

    // Validate field count - must be either 4 or 5 parts
    if (fieldCount != 4 && fieldCount != 5)
    {
        return false;
    }

    std::string_view msgPrefix = fields[0];
    std::string_view majorStr = fields[1];
    std::string_view minorStr = fields[2];

    std::string_view msgSuffix;
    std::string_view patchStr;

    // Handle both 4-part and 5-part formats
    if (fieldCount == 4)
    {
        // Base format: Registry.Major.Minor.MessageKey
        msgSuffix = fields[3];
    }
    else
    {
        // OpenBMC format: Registry.Major.Minor.Patch.MessageKey
        patchStr = fields[3];
        msgSuffix = fields[4];
    }

    // Lookup header using dynamic registry
    auto registryEntry =
        redfish::registries::getRegistryFromPrefix(std::string(msgPrefix));
    if (!registryEntry)
    {
        return false;
    }
    const redfish::registries::Header& hdr = registryEntry->get().header;

    // Compare version strings
    std::string majorVersion = std::to_string(hdr.versionMajor);
    std::string minorVersion = std::to_string(hdr.versionMinor);

    if (majorVersion != majorStr || minorVersion != minorStr)
    {
        return false;
    }

    // For 5-part format, also validate patch version
    if (fieldCount == 5)
    {
        std::string patchVersion = std::to_string(hdr.versionPatch);
        if (patchVersion != patchStr)
        {
            return false;
        }
    }

    // Get registry once and check for message existence
    const auto registry = redfish::registries::getRegistryMessagesFromPrefix(
        std::string(msgPrefix));

    return std::any_of(
        registry.begin(), registry.end(),
        [msgSuffix](const redfish::registries::MessageEntry& messageEntry) {
            BMCWEB_LOG_DEBUG("msgSuffix : {}, messageEntry.first : {}",
                             msgSuffix, messageEntry.first);
            return msgSuffix == messageEntry.first;
        });
}

inline void handleauthenticationpatch(
    const std::shared_ptr<bmcweb::AsyncResp> aResp, std::string interfaces,
    std::string property, bool& authentication)
{
    dbus::utility::getProperty<std::string>(
        "xyz.openbmc_project.mail", "/xyz/openbmc_project/mail/alert",
        interfaces, "UserName",
        [aResp, interfaces, property, authentication](
            const boost::system::error_code ec1, const std::string& username) {
            if (ec1)
            {
                messages::internalError(aResp->res);
                return;
            }
            dbus::utility::getProperty<std::string>(
                "xyz.openbmc_project.mail", "/xyz/openbmc_project/mail/alert",
                interfaces, "Password",
                [aResp, interfaces, property, authentication,
                 username](const boost::system::error_code ec2,
                           const std::string& password) {
                    if (ec2)
                    {
                        messages::internalError(aResp->res);
                        return;
                    }
                    if (username.empty() && password.empty())
                    {
                        anyFailure = true;
                        messages::propertyValueEmpty(aResp->res, username,
                                                     "UserName and Password");
                        return;
                    }
                    else if (username.empty())
                    {
                        anyFailure = true;
                        messages::propertyValueEmpty(aResp->res, username,
                                                     "UserName");
                        return;
                    }
                    else if (password.empty())
                    {
                        anyFailure = true;
                        messages::propertyValueEmpty(aResp->res, password,
                                                     "Password");
                        return;
                    }
                    else
                    {
                        sdbusplus::asio::setProperty(
                            *crow::connections::systemBus,
                            "xyz.openbmc_project.mail",
                            "/xyz/openbmc_project/mail/alert", interfaces,
                            property, authentication,
                            [aResp](const boost::system::error_code& ec) {
                                if (ec)
                                {
                                    BMCWEB_LOG_ERROR(
                                        "D-Bus responses error: {}", ec);
                                    messages::internalError(aResp->res);
                                    return;
                                }
                                anySuccess = true;
                                BMCWEB_LOG_DEBUG(
                                    "Patch Authentication2 SUCESS");
                            });
                    }
                });
        });
}

bool isValidPort(uint16_t port)
{
    // These port's are not allowed to use 0,20,21,22,23,80,161,443,546 this are
    // reserved port's
    return (port >= 1 && port != 20 && port != 21 && port != 22 && port != 23 &&
            port != 80 && port != 161 && port != 443 && port != 546);
}

/* Retrieves a D-Bus property value from the SMTP interface. */
const PropertyValue getSMTPProperty(const std::string& interface,
                                    const std::string& propertyName)
{
    PropertyValue value;
    auto b = sdbusplus::bus::new_default_system();
    auto method = b.new_method_call("xyz.openbmc_project.mail",
                                    "/xyz/openbmc_project/mail/alert",
                                    "org.freedesktop.DBus.Properties", "Get");
    method.append(interface, propertyName);

    auto reply = b.call(method);
    reply.read(value);
    return value;
}

/* Sets a D-Bus property on the SMTP interface asynchronously */
template <typename T>
void setSMTPProperty(const std::shared_ptr<bmcweb::AsyncResp>& aResp,
                     const std::string& interface,
                     const std::string& propertyName, const T& propertyValue)
{
    try
    {
        auto bus = sdbusplus::bus::new_default();
        auto method = bus.new_method_call(
            "xyz.openbmc_project.mail", "/xyz/openbmc_project/mail/alert",
            "org.freedesktop.DBus.Properties", "Set");

        method.append(interface, propertyName, std::variant<T>(propertyValue));

        auto reply = bus.call(method);
        anySuccess = true;
        BMCWEB_LOG_DEBUG("SetSMTPProperty: Successfully set {}", propertyName);
    }
    catch (const sdbusplus::exception::exception& e)
    {
        BMCWEB_LOG_ERROR("SetSMTPProperty: Failed to set {}: {}", propertyName,
                         e.what());
        messages::internalError(aResp->res);
    }
}

/* Applies SMTP patch parameters to the specified configuration
 * (Primary/Secondary). */
inline void handleSmtpPatch(SmtpPatchParams&& input,
                            const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                            const std::string& configType)
{
    const std::string& interface =
        (configType == "Primary") ? interfacePrimary : interfaceSecondary;

    // Helper lambda to check property state (current or being set in this
    // request)
    auto getEffectivePropertyState =
        [&](const std::string& propName,
            const std::optional<bool>& newValue) -> bool {
        if (newValue.has_value())
        {
            return *newValue;
        }
        try
        {
            auto value = getSMTPProperty(interface, propName);
            return std::get<bool>(value);
        }
        catch (const std::exception& e)
        {
            BMCWEB_LOG_ERROR("Error reading {} property: {}", propName,
                             e.what());
            return false;
        }
    };

    if (input.port)
    {
        if (!isValidPort(*input.port))
        {
            anyFailure = true;
            messages::propertyValueIncorrect(asyncResp->res, "Port",
                                             *input.port);
        }
        else
        {
            setSMTPProperty(asyncResp, interface, "Port", *input.port);
        }
    }

    if (input.recipient)
    {
        if (input.recipient->size() > 4)
        {
            anyFailure = true;
            messages::arraySizeTooLong(asyncResp->res, "Recipient", 4);
        }
        else
        {
            setSMTPProperty(asyncResp, interface, "Recipient",
                            *input.recipient);
        }
    }

    if (input.authentication)
    {
        if (*input.authentication)
        {
            if (input.username && input.password)
            {
                if (input.username->empty() && input.password->empty())
                {
                    anyFailure = true;
                    messages::propertyValueEmpty(asyncResp->res,
                                                 *input.username,
                                                 "UserName and Password");
                }
                else if (input.username->empty())
                {
                    anyFailure = true;
                    messages::propertyValueEmpty(asyncResp->res,
                                                 *input.username, "UserName");
                }
                else if (input.password->empty())
                {
                    anyFailure = true;
                    messages::propertyValueEmpty(asyncResp->res,
                                                 *input.password, "Password");
                }
                else
                {
                    setSMTPProperty(asyncResp, interface, "Authentication",
                                    *input.authentication);
                }
            }
            else
            {
                handleauthenticationpatch(asyncResp, interface,
                                          "Authentication",
                                          *input.authentication);
            }
        }
        else
        {
            setSMTPProperty(asyncResp, interface, "Authentication",
                            *input.authentication);
        }
    }

    if (input.username)
    {
        if (input.username->empty())
        {
            auto value = getSMTPProperty(interface, "Authentication");
            bool serviceEnabled = std::get<bool>(value);
            if (serviceEnabled)
            {
                anyFailure = true;
                messages::propertyValueEmpty(asyncResp->res, *input.username,
                                             "UserName");
            }
            else
            {
                setSMTPProperty(asyncResp, interface, "UserName",
                                *input.username);
            }
        }
        else
        {
            setSMTPProperty(asyncResp, interface, "UserName", *input.username);
        }
    }

    if (input.password)
    {
        if (input.password->empty())
        {
            auto value = getSMTPProperty(interface, "Authentication");
            bool serviceEnabled = std::get<bool>(value);
            if (serviceEnabled)
            {
                anyFailure = true;
                messages::propertyValueEmpty(asyncResp->res, *input.password,
                                             "Password");
            }
            else
            {
                setSMTPProperty(asyncResp, interface, "Password",
                                *input.password);
            }
        }
        else
        {
            setSMTPProperty(asyncResp, interface, "Password", *input.password);
        }
    }

    if (input.tlsenable)
    {
        const std::string& cacertFile =
            (configType == "Primary") ? sslPrimaryCACERTFile
                                      : sslSecondaryCACERTFile;
        const std::string& serverKeyFile =
            (configType == "Primary") ? sslPrimaryServerKeyFile
                                      : sslSecondaryServerKeyFile;
        const std::string& serverCrtFile =
            (configType == "Primary") ? sslPrimaryServerCRTFile
                                      : sslSecondaryServerCRTFile;

        if (*input.tlsenable)
        {
            // Skip certificate validation if OAuth is enabled
            bool skipCertValidation =
                getEffectivePropertyState("Oauth", input.oauth);

            if (skipCertValidation)
            {
                BMCWEB_LOG_INFO(
                    "OAuth is enabled, skipping SSL certificate validation for TLS");
            }
            else
            {
                // Validate certificates for traditional TLS
                if (!ensureOpensslKeyPresentAndValid(cacertFile) ||
                    !ensureOpensslKeyPresentAndValid(serverKeyFile) ||
                    !ensureOpensslKeyPresentAndValid(serverCrtFile))
                {
                    anyFailure = true;
                    messages::propertyValueEmpty(
                        asyncResp->res,
                        configType + " SSL certificates missing", "TLSEnable");
                    return;
                }
            }
            setSMTPProperty(asyncResp, interface, "TLSEnable",
                            *input.tlsenable);
        }
        else
        {
            // Cannot disable TLS when OAuth is enabled
            if (getEffectivePropertyState("Oauth", input.oauth))
            {
                anyFailure = true;
                messages::propertyValueNotInList(asyncResp->res, "false",
                                                 "TLSEnable");
                return;
            }
            setSMTPProperty(asyncResp, interface, "TLSEnable",
                            *input.tlsenable);
        }
    }

    if (input.enable)
    {
        setSMTPProperty(asyncResp, interface, "Enable", *input.enable);
    }

    if (input.host)
    {
        setSMTPProperty(asyncResp, interface, "Host", *input.host);
    }

    if (input.sender)
    {
        setSMTPProperty(asyncResp, interface, "Sender", *input.sender);
    }

    // OAuth validation
    if (input.oauth)
    {
        if (*input.oauth &&
            !getEffectivePropertyState("TLSEnable", input.tlsenable))
        {
            anyFailure = true;
            messages::propertyMissing(asyncResp->res, "TLSEnable");
            return;
        }
        setSMTPProperty(asyncResp, interface, "Oauth", *input.oauth);
    }

    // AccessToken validation
    if (input.accessToken)
    {
        if (input.accessToken->empty())
        {
            anyFailure = true;
            messages::propertyMissing(asyncResp->res, "AccessToken");
            return;
        }

        if (!getEffectivePropertyState("TLSEnable", input.tlsenable) ||
            !getEffectivePropertyState("Oauth", input.oauth))
        {
            anyFailure = true;
            messages::propertyValueNotInList(asyncResp->res, *input.accessToken,
                                             "AccessToken");
            return;
        }

        setSMTPProperty(asyncResp, interface, "accesstoken",
                        *input.accessToken);
    }
}

void getEventServiceInfo(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    asyncResp->res.jsonValue["@odata.id"] = "/redfish/v1/EventService";
    asyncResp->res.jsonValue["@odata.type"] =
        json_util::odataType("EventService");
    asyncResp->res.jsonValue["Id"] = "EventService";
    asyncResp->res.jsonValue["Name"] = "Event Service";
    asyncResp->res.jsonValue["Description"] = "Event Service";
    asyncResp->res.jsonValue["ServerSentEventUri"] =
        "/redfish/v1/EventService/SSE";

    asyncResp->res.jsonValue["Subscriptions"]["@odata.id"] =
        "/redfish/v1/EventService/Subscriptions";
    asyncResp->res
        .jsonValue["Actions"]["#EventService.SubmitTestEvent"]["target"] =
        "/redfish/v1/EventService/Actions/EventService.SubmitTestEvent";
    asyncResp->res.jsonValue["Actions"]["#EventService.SubmitTestEvent"]
                            ["@Redfish.ActionInfo"] = boost::urls::format(
        "/redfish/v1/EventService/SubmitTestEventActionInfo");

    const persistent_data::EventServiceConfig eventServiceConfig =
        persistent_data::EventServiceStore::getInstance()
            .getEventServiceConfig();

    asyncResp->res.jsonValue["Status"]["State"] =
        (eventServiceConfig.enabled ? "Enabled" : "Disabled");
    asyncResp->res.jsonValue["ServiceEnabled"] = eventServiceConfig.enabled;
    asyncResp->res.jsonValue["DeliveryRetryAttempts"] =
        eventServiceConfig.retryAttempts;
    asyncResp->res.jsonValue["DeliveryRetryIntervalSeconds"] =
        eventServiceConfig.retryTimeoutInterval;
    asyncResp->res.jsonValue["EventFormatTypes"] = supportedEvtFormatTypes;
    asyncResp->res.jsonValue["RegistryPrefixes"] = supportedRegPrefixes;
    asyncResp->res.jsonValue["ResourceTypes"] = supportedResourceTypes;

    nlohmann::json::object_t supportedSSEFilters;
    supportedSSEFilters["EventFormatType"] = true;
    supportedSSEFilters["MessageId"] = true;
    supportedSSEFilters["MetricReportDefinition"] = true;
    supportedSSEFilters["RegistryPrefix"] = true;
    supportedSSEFilters["OriginResource"] = false;
    supportedSSEFilters["ResourceType"] = false;

    asyncResp->res.jsonValue["SSEFilterPropertiesSupported"] =
        std::move(supportedSSEFilters);
    getSmtpConfig(asyncResp, "xyz.openbmc_project.mail.alert.primary",
                  "PrimaryConfiguration");
    getSmtpConfig(asyncResp, "xyz.openbmc_project.mail.alert.secondary",
                  "SecondaryConfiguration");
    getSmtpSSLCertificates(asyncResp);

    asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["PrimaryConfiguration"]
                            ["@odata.type"] =
        "#AmiEventService.PrimaryConfiguration";
    asyncResp->res.jsonValue["Oem"]["Ami"]["SMTP"]["SecondaryConfiguration"]
                            ["@odata.type"] =
        "#AmiEventService.SecondaryConfiguration";

    asyncResp->res
        .jsonValue["Oem"]["Ami"]["SMTP"]["PrimaryConfiguration"]["Actions"]
                  ["#AmiEventService.PrimaryConfiguration"]["target"] =
        "/redfish/v1/EventService/Actions/Oem/Ami/SMTP.PrimarySSLCertificateUpload";
    asyncResp->res
        .jsonValue["Oem"]["Ami"]["SMTP"]["SecondaryConfiguration"]["Actions"]
                  ["#AmiEventService.SecondaryConfiguration"]["target"] =
        "/redfish/v1/EventService/Actions/Oem/Ami/SMTP.SecondarySSLCertificateUpload";
}

inline void getEventServiceSubscriptionIdInfo(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& param)
{
    std::shared_ptr<Subscription> subValue =
        EventServiceManager::getInstance().getSubscription(param);
    const std::string& id = param;

    // Check for eth{N}_ format
    if (param.starts_with("eth"))
    {
        getSnmpTrapClient(asyncResp, param);
        return;
    }
    else
    {
        if (subValue == nullptr)
        {
            // Lookup in Kafka subscriptions
            KafkaManager::getInstance().getSubscription(param, asyncResp);
            return;
        }
        asyncResp->res.jsonValue["@odata.type"] =
            json_util::odataType("EventDestination");
        asyncResp->res.jsonValue["Protocol"] =
            event_destination::EventDestinationProtocol::Redfish;
        asyncResp->res.jsonValue["@odata.id"] = boost::urls::format(
            "/redfish/v1/EventService/Subscriptions/{}", id);
        asyncResp->res.jsonValue["Id"] = id;
        asyncResp->res.jsonValue["Name"] = "Event Destination " + id;
        asyncResp->res.jsonValue["Destination"] =
            subValue->userSub->destinationUrl;
        asyncResp->res.jsonValue["SubscriptionType"] =
            subValue->userSub->subscriptionType;
        asyncResp->res.jsonValue["EventFormatType"] =
            subValue->userSub->eventFormatType;
    }

    asyncResp->res.jsonValue["Context"] =
        ((subValue != nullptr) && !subValue->userSub->customText.empty())
            ? subValue->userSub->customText
            : "Event_Sub_" + id;
    asyncResp->res.jsonValue["HttpHeaders"] = nlohmann::json::array();
    asyncResp->res.jsonValue["RegistryPrefixes"] =
        subValue->userSub->registryPrefixes;
    asyncResp->res.jsonValue["ResourceTypes"] =
        subValue->userSub->resourceTypes;
    asyncResp->res.jsonValue["MessageIds"] = subValue->userSub->registryMsgIds;
    asyncResp->res.jsonValue["DeliveryRetryPolicy"] =
        subValue->userSub->retryPolicy;
    asyncResp->res.jsonValue["SendHeartbeat"] =
        subValue->userSub->sendHeartbeat;
    asyncResp->res.jsonValue["HeartbeatIntervalMinutes"] =
        subValue->userSub->hbIntervalMinutes;
    asyncResp->res.jsonValue["VerifyCertificate"] =
        subValue->userSub->verifyCertificate;
    asyncResp->res.jsonValue["Status"]["Health"] = "OK";
    asyncResp->res.jsonValue["Status"]["State"] = subValue->userSub->state;

    nlohmann::json::array_t mrdJsonArray;
    for (const auto& mdrUri : subValue->userSub->metricReportDefinitions)
    {
        nlohmann::json::object_t mdr;
        mdr["@odata.id"] = mdrUri;
        mrdJsonArray.emplace_back(std::move(mdr));
    }
    asyncResp->res.jsonValue["MetricReportDefinitions"] = mrdJsonArray;
}

inline void requestRoutesEventService(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/EventService/")
        .privileges(redfish::privileges::getEventService)
        .methods(boost::beast::http::verb::get)(
            [&app](const crow::Request& req,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp) {
                if (!redfish::setUpRedfishRoute(app, req, asyncResp))
                {
                    return;
                }
                getEventServiceInfo(asyncResp);
            });

    BMCWEB_ROUTE(app, "/redfish/v1/EventService/")
        .privileges(redfish::privileges::patchEventService)
        .methods(boost::beast::http::verb::patch)(
            [&app](const crow::Request& req,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp) {
                if (!redfish::setUpRedfishRoute(app, req, asyncResp))
                {
                    return;
                }

                // If SMTP is patched directly with a non-object type (for
                // example [] or true), treat it as a read-only property patch.
                if (!req.body().empty() && nlohmann::json::accept(req.body()))
                {
                    nlohmann::json requestBody =
                        nlohmann::json::parse(req.body(), nullptr, false);
                    if (!requestBody.is_discarded())
                    {
                        const nlohmann::json::json_pointer smtpPath(
                            "/Oem/Ami/SMTP");
                        const nlohmann::json* smtp =
                            requestBody.contains(smtpPath)
                                ? &requestBody.at(smtpPath)
                                : nullptr;

                        if (smtp != nullptr && !smtp->is_object())
                        {
                            messages::propertyNotWritable(asyncResp->res,
                                                          "SMTP");
                            return;
                        }
                    }
                }

                anySuccess = false;
                anyFailure = false;
                std::optional<bool> serviceEnabled;
                std::optional<uint32_t> retryAttempts;
                std::optional<uint32_t> retryInterval;
                SmtpPatchParams primarySmtpConfig;
                SmtpPatchParams secondarySmtpConfig;

                if (!json_util::readJsonPatch(                         //
                        req, asyncResp->res,                           //
                        "ServiceEnabled", serviceEnabled,              //
                        "DeliveryRetryAttempts", retryAttempts,        //
                        "DeliveryRetryIntervalSeconds", retryInterval, //
                        "Oem/Ami/SMTP/PrimaryConfiguration/Authentication",
                        primarySmtpConfig.authentication,              //
                        "Oem/Ami/SMTP/PrimaryConfiguration/Enable",
                        primarySmtpConfig.enable,
                        "Oem/Ami/SMTP/PrimaryConfiguration/Host",
                        primarySmtpConfig.host,
                        "Oem/Ami/SMTP/PrimaryConfiguration/Password",
                        primarySmtpConfig.password,
                        "Oem/Ami/SMTP/PrimaryConfiguration/Port",
                        primarySmtpConfig.port,
                        "Oem/Ami/SMTP/PrimaryConfiguration/Recipient",
                        primarySmtpConfig.recipient,
                        "Oem/Ami/SMTP/PrimaryConfiguration/Sender",
                        primarySmtpConfig.sender,
                        "Oem/Ami/SMTP/PrimaryConfiguration/TLSEnable",
                        primarySmtpConfig.tlsenable,
                        "Oem/Ami/SMTP/PrimaryConfiguration/UserName",
                        primarySmtpConfig.username,
                        "Oem/Ami/SMTP/PrimaryConfiguration/OAUTH",
                        primarySmtpConfig.oauth,
                        "Oem/Ami/SMTP/PrimaryConfiguration/AccessToken",
                        primarySmtpConfig.accessToken,
                        "Oem/Ami/SMTP/SecondaryConfiguration/Authentication",
                        secondarySmtpConfig.authentication,
                        "Oem/Ami/SMTP/SecondaryConfiguration/Enable",
                        secondarySmtpConfig.enable,
                        "Oem/Ami/SMTP/SecondaryConfiguration/Host",
                        secondarySmtpConfig.host,
                        "Oem/Ami/SMTP/SecondaryConfiguration/Password",
                        secondarySmtpConfig.password,
                        "Oem/Ami/SMTP/SecondaryConfiguration/Port",
                        secondarySmtpConfig.port,
                        "Oem/Ami/SMTP/SecondaryConfiguration/Recipient",
                        secondarySmtpConfig.recipient,
                        "Oem/Ami/SMTP/SecondaryConfiguration/Sender",
                        secondarySmtpConfig.sender,
                        "Oem/Ami/SMTP/SecondaryConfiguration/TLSEnable",
                        secondarySmtpConfig.tlsenable,
                        "Oem/Ami/SMTP/SecondaryConfiguration/UserName",
                        secondarySmtpConfig.username,
                        "Oem/Ami/SMTP/SecondaryConfiguration/OAUTH",
                        secondarySmtpConfig.oauth,
                        "Oem/Ami/SMTP/SecondaryConfiguration/AccessToken",
                        secondarySmtpConfig.accessToken))
                {
                    return;
                }

                persistent_data::EventServiceConfig eventServiceConfig =
                    persistent_data::EventServiceStore::getInstance()
                        .getEventServiceConfig();

                if (serviceEnabled)
                {
                    eventServiceConfig.enabled = *serviceEnabled;
                }

                if (retryAttempts)
                {
                    // Supported range [1-3]
                    if ((*retryAttempts < 1) || (*retryAttempts > 3))
                    {
                        anyFailure = true;
                        messages::queryParameterOutOfRange(
                            asyncResp->res, std::to_string(*retryAttempts),
                            "DeliveryRetryAttempts", "[1-3]");
                    }
                    else
                    {
                        eventServiceConfig.retryAttempts = *retryAttempts;
                    }
                }

                if (retryInterval)
                {
                    // Supported range [5 - 180]
                    if ((*retryInterval < 5) || (*retryInterval > 180))
                    {
                        anyFailure = true;
                        messages::queryParameterOutOfRange(
                            asyncResp->res, std::to_string(*retryInterval),
                            "DeliveryRetryIntervalSeconds", "[5-180]");
                    }
                    else
                    {
                        eventServiceConfig.retryTimeoutInterval =
                            *retryInterval;
                    }
                }

                /* handle primary and secondary SMPT configuration */
                if (primarySmtpConfig.hasValue())
                {
                    handleSmtpPatch(std::move(primarySmtpConfig), asyncResp,
                                    "Primary");
                }
                if (secondarySmtpConfig.hasValue())
                {
                    handleSmtpPatch(std::move(secondarySmtpConfig), asyncResp,
                                    "Secondary");
                }

                if (anyFailure && !anySuccess)
                {
                    asyncResp->res.result(
                        boost::beast::http::status::bad_request);
                    return;
                }
                else
                {
                    EventServiceManager::getInstance().setEventServiceConfig(
                        eventServiceConfig);
                    getEventServiceInfo(asyncResp);
                    asyncResp->res.result(boost::beast::http::status::ok);
                    return;
                }
            });
}

inline void handleSubmitTestEventActionGet(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    asyncResp->res.jsonValue["@odata.type"] =
        json_util::odataType("ActionInfo");
    asyncResp->res.jsonValue["@odata.id"] = boost::urls::format(
        "/redfish/v1/EventService/SubmitTestEventActionInfo");
    asyncResp->res.jsonValue["Name"] = "SubmitTestEvent Action Info";
    asyncResp->res.jsonValue["Id"] = "SubmitTestEventActionInfo";
    asyncResp->res.jsonValue["Description"] =
        "This action is used to generate a test event.";
    nlohmann::json::object_t MessageId;
    MessageId["DataType"] = "String";
    MessageId["Name"] = "MessageId";
    MessageId["Required"] = true;
    nlohmann::json::object_t EventId;
    EventId["DataType"] = "String";
    EventId["Name"] = "EventId";
    EventId["Required"] = false;
    nlohmann::json::object_t EventTimestamp;
    EventTimestamp["DataType"] = "String";
    EventTimestamp["Name"] = "EventTimestamp";
    EventTimestamp["Required"] = false;
    nlohmann::json::object_t MessageArgs;
    MessageArgs["DataType"] = "StringArray";
    MessageArgs["Name"] = "MessageArgs";
    MessageArgs["Required"] = false;
    nlohmann::json::object_t OriginOfCondition;
    OriginOfCondition["DataType"] = "String";
    OriginOfCondition["Name"] = "OriginOfCondition";
    OriginOfCondition["Required"] = false;
    nlohmann::json::object_t Message;
    Message["DataType"] = "String";
    Message["Name"] = "Message";
    Message["Required"] = false;
    nlohmann::json::object_t EventGroupId;
    EventGroupId["DataType"] = "Number";
    EventGroupId["Name"] = "EventGroupId";
    EventGroupId["Required"] = false;
    nlohmann::json::object_t Severity;
    Severity["DataType"] = "String";
    Severity["Name"] = "Severity";
    Severity["Required"] = false;
    nlohmann::json::array_t parameters;
    parameters.push_back(std::move(MessageId));
    parameters.push_back(std::move(EventId));
    parameters.push_back(std::move(EventTimestamp));
    parameters.push_back(std::move(MessageArgs));
    parameters.push_back(std::move(OriginOfCondition));
    parameters.push_back(std::move(Message));
    parameters.push_back(std::move(EventGroupId));
    parameters.push_back(std::move(Severity));
    asyncResp->res.jsonValue["Parameters"] = std::move(parameters);
}

inline const registries::Header* getRegistryHeader(const std::string& registry)
{
    auto entry = registries::getRegistryFromPrefix(registry);
    if (entry)
    {
        return &entry->get().header;
    }
    return nullptr;
}

inline void requestRoutesSubmitTestEvent(App& app)
{
    BMCWEB_ROUTE(
        app, "/redfish/v1/EventService/Actions/EventService.SubmitTestEvent/")
        .privileges(redfish::privileges::postEventService)
        .methods(boost::beast::http::verb::post)(
            [&app](const crow::Request& req,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp) {
                if (!redfish::setUpRedfishRoute(app, req, asyncResp))
                {
                    return;
                }

                TestEvent testEvent;
                // clang-format off
                
                if (!json_util::readJsonAction(
                        req, asyncResp->res,
                        "EventGroupId", testEvent.eventGroupId,
                        "EventId", testEvent.eventId,
                        "EventTimestamp", testEvent.eventTimestamp,
                        "Message", testEvent.message,
                        "MessageArgs", testEvent.messageArgs,
                        "MessageId", testEvent.messageId,
                        "OriginOfCondition", testEvent.originOfCondition,
                        "Resolution", testEvent.resolution,
                        "Severity", testEvent.severity))
                {
                    return;
                }
                if (testEvent.messageId.has_value())
                {
                     if(!validateMsgId(testEvent.messageId.value()))
                    {
                        messages::propertyValueNotInList(asyncResp->res,
                                            *testEvent.messageId, "MessageId");
                        return;
                    }
                }
                // clang-format on
                if (!EventServiceManager::getInstance().sendTestEventLog(
                        testEvent))
                {
                    messages::serviceDisabled(asyncResp->res,
                                              "/redfish/v1/EventService/");
                    return;
                }
                asyncResp->res.result(boost::beast::http::status::no_content);
            });

    BMCWEB_ROUTE(app, "/redfish/v1/EventService/SubmitTestEventActionInfo/")
        .privileges(redfish::privileges::getActionInfo)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleSubmitTestEventActionGet, std::ref(app)));
}

inline void requestRoutesSSLEvent(App& app)
{
    BMCWEB_ROUTE(
        app,
        "/redfish/v1/EventService/Actions/Oem/Ami/SMTP.PrimarySSLCertificateUpload")
        .privileges(redfish::privileges::postEventService)
        .methods(boost::beast::http::verb::post)(std::bind_front(
            handleSSLCertificatePrimaryUploadAction, std::ref(app)));
    BMCWEB_ROUTE(
        app,
        "/redfish/v1/EventService/Actions/Oem/Ami/SMTP.SecondarySSLCertificateUpload")
        .privileges(redfish::privileges::postEventService)
        .methods(boost::beast::http::verb::post)(std::bind_front(
            handleSSLCertificateSecondaryUploadAction, std::ref(app)));
}

inline std::string removeProtocol(const std::string& url)
{
    std::regex pattern("^.+://");
    return std::regex_replace(url, pattern, "");
}

// Ensures bare IPv6 addresses in snmp:// URLs are properly bracketed.
// boost::urls rejects "snmp://2001:db8::1:162" (bare IPv6) but accepts
// "snmp://[2001:db8::1]:162". This function detects multiple colons in
// the host and wraps them in brackets before the URL is parsed.
// Non-snmp:// URLs and already-bracketed IPv6 addresses are returned unchanged.
inline std::string normalizeSnmpIpv6Url(std::string_view destination)
{
    std::string url(destination);
    if (!url.starts_with("snmp://"))
    {
        return url;
    }

    std::string_view rest(url);
    rest.remove_prefix(7); // remove "snmp://"

    size_t pathPos = rest.find('/');
    std::string_view authority =
        (pathPos == std::string_view::npos) ? rest : rest.substr(0, pathPos);

    size_t atPos = authority.rfind('@');
    std::string_view userInfo = (atPos == std::string_view::npos)
                                    ? std::string_view{}
                                    : authority.substr(0, atPos + 1);
    std::string_view hostPort = (atPos == std::string_view::npos)
                                    ? authority
                                    : authority.substr(atPos + 1);

    if (hostPort.empty() || hostPort.front() == '[')
    {
        return url;
    }

    // If host contains multiple ':', treat it as bare IPv6 and bracket it.
    size_t colonCount =
        static_cast<size_t>(std::count(hostPort.begin(), hostPort.end(), ':'));
    if (colonCount < 2)
    {
        return url;
    }

    std::string normalized = "snmp://";
    normalized.append(userInfo);

    // A full-form IPv6 address has exactly 7 colons (8 groups).
    // If colonCount > 7 the extra colon separates the port; bracket only IPv6.
    if (colonCount > 7)
    {
        size_t lastColon = hostPort.rfind(':');
        normalized.push_back('[');
        normalized.append(hostPort.substr(0, lastColon));
        normalized.push_back(']');
        normalized.push_back(':');
        normalized.append(hostPort.substr(lastColon + 1));
    }
    else
    {
        normalized.push_back('[');
        normalized.append(hostPort);
        normalized.push_back(']');
    }

    if (pathPos != std::string_view::npos)
    {
        normalized.append(rest.substr(pathPos));
    }

    return normalized;
}

inline std::string_view getDbusObjectName(std::string_view path)
{
    const size_t lastPos = path.rfind('/');
    if (lastPos == std::string_view::npos || lastPos + 1 >= path.size())
    {
        return std::string_view{};
    }
    return path.substr(lastPos + 1);
}

inline bool isRequestedObjectPresentInDbusPaths(
    std::string_view objectName, const std::vector<std::string>& dbusPaths)
{
    if (objectName.empty())
    {
        return false;
    }

    for (const std::string& path : dbusPaths)
    {
        if (getDbusObjectName(path) == objectName)
        {
            return true;
        }
    }

    return false;
}

// Classifies the entry-ID format used by each subscription/alert table.
//   Snmp       – "eth{iface}_{slot}"       prefix starts with "eth",
//                                          max = snmpSubscriptionSlotCount
//   List       – "List_{N}"                prefix must equal "List",
//                                          max = 10
//   PolicyList – "PolicyList_eth{name}_{N}" prefix starts with
//   "PolicyList_eth",
//                                          max = 15
enum class EntryType
{
    Snmp,
    List,
    PolicyList
};

// Parses any of the three subscription/alert entry-ID formats.
//
// The numeric index after the *last* underscore is extracted and validated
// against the maximum allowed by `type`.  When `outPrefix` is non-null it is
// set to the portion of `entryId` before the last underscore (i.e., the
// interface name for Snmp, or the list name for List / PolicyList).
//
// Returns true when parsing succeeds and the index is within range;
// returns false for any format or range error (no error messages are emitted).
inline bool parseSubscriptionEntryId(const std::string& entryId, EntryType type,
                                     size_t& entryIndex,
                                     std::string* outPrefix = nullptr)
{
    std::string_view requiredPrefix;
    size_t maxCount = 0;
    switch (type)
    {
        case EntryType::Snmp:
            requiredPrefix = "eth";
            maxCount = snmpSubscriptionSlotCount;
            break;
        case EntryType::List:
            requiredPrefix = "List";
            maxCount = 10;
            break;
        case EntryType::PolicyList:
            requiredPrefix = "PolicyList_eth";
            maxCount = 15;
            break;
    }

    if (!entryId.starts_with(requiredPrefix))
    {
        return false;
    }

    const size_t pos = entryId.rfind('_');
    if (pos == std::string::npos || pos + 1 >= entryId.size())
    {
        return false;
    }

    int idx = 0;
    std::string_view suffix(entryId.data() + pos + 1, entryId.size() - pos - 1);
    auto [endPtr, ec] =
        std::from_chars(suffix.data(), suffix.data() + suffix.size(), idx);
    if (ec != std::errc{} || endPtr != suffix.data() + suffix.size() ||
        idx < 0 || static_cast<size_t>(idx) >= maxCount)
    {
        return false;
    }

    entryIndex = static_cast<size_t>(idx);
    if (outPrefix != nullptr)
    {
        *outPrefix = entryId.substr(0, pos);
    }
    return true;
}

void handleEventServiceSubscriptionPostMember(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& param, bool allowSnmpProtocols = true)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    // For Redfish event subscription.
    if (EventServiceManager::getInstance().getNumberOfSubscriptions() >=
        maxNoOfSubscriptions)
    {
        messages::eventSubscriptionLimitExceeded(asyncResp->res);
        return;
    }
    std::string destUrl;
    std::string protocol;
    std::optional<bool> verifyCertificate;
    std::optional<std::string> vId;
    std::optional<std::string> context;
    std::optional<std::string> subscriptionType;
    std::optional<std::string> eventFormatType2;
    std::optional<std::string> retryPolicy;
    std::optional<bool> sendHeartbeat;
    std::optional<uint64_t> hbIntervalMinutes;
    std::optional<std::vector<std::string>> msgIds;
    std::optional<std::vector<std::string>> regPrefixes;
    std::optional<std::vector<std::string>> originResources;
    std::optional<std::vector<std::string>> resTypes;
    std::optional<std::vector<nlohmann::json::object_t>> headers;
    std::optional<std::vector<nlohmann::json::object_t>> mrdJsonArray;
    std::optional<nlohmann::json> snmpObj;
    std::optional<nlohmann::json> oemObj;
    std::optional<std::string> trapCommunity;

    std::string interfaceName;
    int slotIndex = -1;
    if (param.starts_with("eth"))
    {
        size_t underscorePos = param.find('_');
        if (underscorePos != std::string::npos)
        {
            interfaceName = param.substr(0, underscorePos);
            try
            {
                slotIndex = std::stoi(param.substr(underscorePos + 1));
            }
            catch (const std::exception&)
            {
                BMCWEB_LOG_ERROR("Failed to parse slot index from param: {}",
                                 param);
            }
        }
    }
    if (!json_util::readJsonPatch(                         //
            req, asyncResp->res,                           //
            "Destination", destUrl,                        //
            "Context", context,                            //
            "Protocol", protocol,                          //
            "SubscriptionType", subscriptionType,          //
            "EventFormatType", eventFormatType2,           //
            "HeartbeatIntervalMinutes", hbIntervalMinutes, //
            "HttpHeaders", headers,                        //
            "RegistryPrefixes", regPrefixes,               //
            "MessageIds", msgIds,                          //
            "OriginResources", originResources,            //
            "Id", vId,                                     //
            "DeliveryRetryPolicy", retryPolicy,            //
            "MetricReportDefinitions", mrdJsonArray,       //
            "ResourceTypes", resTypes,                     //
            "SendHeartbeat", sendHeartbeat,                //
            "VerifyCertificate", verifyCertificate,        //
            "SNMP", snmpObj, "Oem", oemObj))
    {
        BMCWEB_LOG_ERROR("bmcweb: JSON Patch reading failed");
        return;
    }

    if (protocol.empty())
    {
        messages::propertyValueEmpty(asyncResp->res, protocol, "Protocol");
        return;
    }

    if (!allowSnmpProtocols &&
        (protocol == "SNMPv1" || protocol == "SNMPv2c" || protocol == "SNMPv3"))
    {
        messages::propertyValueNotInList(asyncResp->res, protocol, "Protocol");
        return;
    }

    if (protocol == "SNMPv1" || protocol == "SNMPv2c")
    {
        if (snmpObj && !snmpObj.value().empty())
        {
            if (!json_util::readJson(*snmpObj, asyncResp->res, "TrapCommunity",
                                     trapCommunity))
            {
                BMCWEB_LOG_ERROR(
                    "bmcweb: SNMP/TrapCommunity JSON reading failed");
                return;
            }
        }

        if (!trapCommunity || trapCommunity.value().empty())
        {
            messages::propertyMissing(asyncResp->res, "SNMP/TrapCommunity");
            return;
        }

        if (interfaceName.empty())
        {
            messages::propertyMissing(asyncResp->res, "LanChannel (from URI)");
            return;
        }
    }

    if (protocol == "SNMPv1" || protocol == "SNMPv2c" || protocol == "SNMPv3")
    {
        if (interfaceName.empty() || slotIndex < 0 || slotIndex > 14)
        {
            messages::propertyValueIncorrect(asyncResp->res, "URI", param);
            return;
        }
    }

    if (vId)
    {
        messages::propertyNotWritable(asyncResp->res, "Id");
        asyncResp->res.result(boost::beast::http::status::bad_request);
        return;
    }

    if (protocol == "Oem" || protocol == "Kafka")
    {
        // Handle to support Kafka streaming support
        if (!oemObj)
        {
            messages::propertyMissing(asyncResp->res, "Oem");
            return;
        }
        KafkaManager::getInstance().createSubscription(*oemObj, destUrl,
                                                       context, asyncResp);
        return;
    }

    // https://stackoverflow.com/questions/417142/what-is-the-maximum-length-of-a-url-in-different-browsers
    static constexpr const uint16_t maxDestinationSize = 2000;
    if (destUrl.size() > maxDestinationSize)
    {
        messages::stringValueTooLong(asyncResp->res, "Destination",
                                     maxDestinationSize);
        return;
    }

    if (regPrefixes && msgIds)
    {
        if (!regPrefixes->empty() && !msgIds->empty())
        {
            messages::propertyValueConflict(asyncResp->res, "MessageIds",
                                            "RegistryPrefixes");
            return;
        }
    }

    std::string normalizedDestination = normalizeSnmpIpv6Url(destUrl);
    boost::system::result<boost::urls::url> url =
        boost::urls::parse_absolute_uri(normalizedDestination);
    if (!url)
    {
        BMCWEB_LOG_WARNING("Failed to validate and split destination url");
        messages::propertyValueFormatError(asyncResp->res, destUrl,
                                           "Destination");
        return;
    }

    if (url->host().empty())
    {
        messages::propertyValueFormatError(asyncResp->res, destUrl,
                                           "Destination");
        return;
    }

    // SNMP destinations are expected to be direct IP endpoints.
    if (protocol == "SNMPv1" || protocol == "SNMPv2c" || protocol == "SNMPv3")
    {
        boost::system::error_code ec;
        boost::asio::ip::make_address(url->host(), ec);
        if (ec)
        {
            messages::propertyValueFormatError(asyncResp->res, destUrl,
                                               "Destination");
            return;
        }
    }

    url->normalize();

    // port_number returns zero if it is not a valid representable port
    if (url->has_port() && url->port_number() == 0)
    {
        BMCWEB_LOG_WARNING("{} is an invalid port in destination url",
                           url->port());
        messages::propertyValueFormatError(asyncResp->res, destUrl,
                                           "Destination");
        return;
    }

    crow::utility::setProtocolDefaults(*url, protocol);
    crow::utility::setPortDefaults(*url);

    if (url->path().empty())
    {
        url->set_path("/");
    }

    if (protocol != "SNMPv3" && url->has_userinfo())
    {
        messages::propertyValueFormatError(asyncResp->res, destUrl,
                                           "Destination");
        return;
    }

    if (req.session == nullptr || req.session->username.empty())
    {
        BMCWEB_LOG_ERROR("Request Session Undefined");
        messages::noValidSession(asyncResp->res);
        return;
    }

    std::shared_ptr<Subscription> subValue = std::make_shared<Subscription>(
        std::make_shared<persistent_data::UserSubscription>(), *url,
        getIoContext());

    subValue->userSub->destinationUrl = *url;
    subValue->userSub->owner = req.session->username;

    if (subscriptionType)
    {
        if ((protocol == "Redfish" && *subscriptionType != "RedfishEvent") ||
            (protocol == "SNMPv2c" && *subscriptionType != "SNMPInform") ||
            (protocol == "SNMPv3" && *subscriptionType != "SNMPInform") ||
            (protocol == "SNMPv1" && *subscriptionType != "SNMPTrap"))
        {
            messages::propertyValueNotInList(asyncResp->res, *subscriptionType,
                                             "SubscriptionType");
            return;
        }
        subValue->userSub->subscriptionType = *subscriptionType;
    }
    else
    {
        if (protocol == "SNMPv1")
        {
            subValue->userSub->subscriptionType = "SNMPTrap";
        }
        else if (protocol == "SNMPv2c" || protocol == "SNMPv3")
        {
            subValue->userSub->subscriptionType = "SNMPInform";
        }
        else
        {
            subValue->userSub->subscriptionType = "RedfishEvent";
        }
    }

    if ((protocol != "Redfish") && (protocol != "SNMPv2c") &&
        (protocol != "SNMPv3") && (protocol != "SNMPv1"))
    {
        messages::propertyValueNotInList(asyncResp->res, protocol, "Protocol");
        return;
    }
    subValue->userSub->protocol = protocol;

    if (verifyCertificate)
    {
        subValue->userSub->verifyCertificate = *verifyCertificate;
    }

    if (eventFormatType2)
    {
        if (protocol == "SNMPv2c" || protocol == "SNMPv3" ||
            protocol == "SNMPv1")
        {
            if (*eventFormatType2 != "Event")
            {
                messages::propertyValueNotInList(
                    asyncResp->res, *eventFormatType2, "EventFormatType");
                return;
            }
            subValue->userSub->eventFormatType = *eventFormatType2;
        }
        else
        {
            if (std::ranges::find(supportedEvtFormatTypes, *eventFormatType2) ==
                supportedEvtFormatTypes.end())
            {
                messages::propertyValueNotInList(
                    asyncResp->res, *eventFormatType2, "EventFormatType");
                return;
            }
            subValue->userSub->eventFormatType = *eventFormatType2;
        }
    }
    else
    {
        subValue->userSub->eventFormatType = "Event";
    }

    if (context)
    {
        // This value is selected arbitrarily.
        constexpr const size_t maxContextSize = 256;
        if (context->size() > maxContextSize)
        {
            messages::stringValueTooLong(asyncResp->res, "Context",
                                         maxContextSize);
            return;
        }
        subValue->userSub->customText = *context;
    }

    if (headers)
    {
        size_t cumulativeLen = 0;

        for (const nlohmann::json::object_t& headerChunk : *headers)
        {
            for (const auto& item : headerChunk)
            {
                const std::string* value =
                    item.second.get_ptr<const std::string*>();
                if (value == nullptr)
                {
                    messages::propertyValueFormatError(
                        asyncResp->res, item.second,
                        "HttpHeaders/" + item.first);
                    return;
                }
                // Adding a new json value is the size of the key, +
                // the size of the value + 2 * 2 quotes for each, +
                // the colon and space between. example:
                // "key": "value"
                cumulativeLen += item.first.size() + value->size() + 6;
                // This value is selected to mirror http_connection.hpp
                constexpr const uint16_t maxHeaderSizeED = 8096;
                if (cumulativeLen > maxHeaderSizeED)
                {
                    messages::arraySizeTooLong(asyncResp->res, "HttpHeaders",
                                               maxHeaderSizeED);
                    return;
                }
                subValue->userSub->httpHeaders.set(item.first, *value);
            }
        }
    }

    if (regPrefixes)
    {
        for (const std::string& it : *regPrefixes)
        {
            if (std::ranges::find(supportedRegPrefixes, it) ==
                supportedRegPrefixes.end())
            {
                messages::propertyValueNotInList(asyncResp->res, it,
                                                 "RegistryPrefixes");
                return;
            }
        }
        subValue->userSub->registryPrefixes = *regPrefixes;
    }

    if (originResources)
    {
        subValue->userSub->originResources = *originResources;
    }

    if (resTypes)
    {
        for (const std::string& it : *resTypes)
        {
            if (std::ranges::find(supportedResourceTypes, it) ==
                supportedResourceTypes.end())
            {
                messages::propertyValueNotInList(asyncResp->res, it,
                                                 "ResourceTypes");
                return;
            }
        }
        subValue->userSub->resourceTypes = *resTypes;
    }

    if (msgIds)
    {
        std::vector<std::string> registryPrefix;

        // If no registry prefixes are mentioned, consider all
        // supported prefixes
        if (subValue->userSub->registryPrefixes.empty())
        {
            registryPrefix.assign(supportedRegPrefixes.begin(),
                                  supportedRegPrefixes.end());
        }
        else
        {
            registryPrefix = subValue->userSub->registryPrefixes;
        }

        for (const std::string& id : *msgIds)
        {
            bool validId = false;

            // Check for Message ID in each of the selected Registry
            for (const std::string& it : registryPrefix)
            {
                const redfish::registries::MessageEntries registry =
                    redfish::registries::getRegistryMessagesFromPrefix(it);

                if (std::ranges::any_of(
                        registry, [&id](const redfish::registries::MessageEntry&
                                            messageEntry) {
                            return id == messageEntry.first;
                        }))
                {
                    validId = true;
                    break;
                }
            }

            if (!validId)
            {
                messages::propertyValueNotInList(asyncResp->res, id,
                                                 "MessageIds");
                return;
            }
        }

        subValue->userSub->registryMsgIds = *msgIds;
    }

    if (retryPolicy)
    {
        if (std::ranges::find(supportedRetryPolicies, *retryPolicy) ==
            supportedRetryPolicies.end())
        {
            messages::propertyValueNotInList(asyncResp->res, *retryPolicy,
                                             "DeliveryRetryPolicy");
            return;
        }
        subValue->userSub->retryPolicy = *retryPolicy;
    }
    else
    {
        subValue->userSub->retryPolicy = "TerminateAfterRetries";
    }

    if (sendHeartbeat)
    {
        subValue->userSub->sendHeartbeat = *sendHeartbeat;
    }
    if (hbIntervalMinutes)
    {
        if (*hbIntervalMinutes < 1 || *hbIntervalMinutes > 65535)
        {
            messages::propertyValueOutOfRange(
                asyncResp->res, *hbIntervalMinutes, "HeartbeatIntervalMinutes");
            return;
        }
        subValue->userSub->hbIntervalMinutes = *hbIntervalMinutes;
    }

    if (mrdJsonArray)
    {
        for (nlohmann::json::object_t& mrdObj : *mrdJsonArray)
        {
            std::string mrdUri;

            if (!json_util::readJsonObject( //
                    mrdObj, asyncResp->res, //
                    "@odata.id", mrdUri     //
                    ))

            {
                return;
            }
            subValue->userSub->metricReportDefinitions.emplace_back(mrdUri);
        }
    }

    subValue->userSub->state = "Enabled";

    std::string normalizedUrl = url->buffer();

    if (protocol == "SNMPv2c" || protocol == "SNMPv3" || protocol == "SNMPv1")
    {
        if (EventServiceManager::getInstance().isDuplicateDestination(
                normalizedUrl))
        {
            messages::resourceAlreadyExists(asyncResp->res, "EventDestination",
                                            "Destination", normalizedUrl);
            return;
        }
        auto subId = std::make_shared<std::string>();
        snmpCompletedOperations = 0;
        auto snmpCompletionHandler =
            [asyncResp, subId, trapCommunity, protocol](bool success) {
                if (success)
                {
                    snmpCompletedOperations++;
                }

                if ((trapCommunity && (snmpCompletedOperations == 2)) ||
                    (protocol == "SNMPv3" && (snmpCompletedOperations == 1)))
                {
                    getEventServiceSubscriptionIdInfo(asyncResp, *subId);
                    asyncResp->res.addHeader(
                        "Location",
                        "/redfish/v1/EventService/Subscriptions/" + *subId);
                    asyncResp->res.result(boost::beast::http::status::created);
                }
            };
        auto value = getSnmpProtocol();
        auto protocolStatus = std::get<bool>(value);
        if (!protocolStatus)
        {
            messages::serviceDisabled(asyncResp->res, "SNMP");
            asyncResp->res.result(boost::beast::http::status::bad_request);
            return;
        }
        if (protocol == "SNMPv2c" || protocol == "SNMPv1")
        {
            std::string hostaddress = url->host_address();
            uint16_t portnumber = url->port_number();
            std::string user_name = url->user();

            if (trapCommunity && !trapCommunity.value().empty())
            {
                snmpCompletionHandler(true);
                addSnmpTrapClient(asyncResp, hostaddress, portnumber, protocol,
                                  user_name, subValue, *trapCommunity,
                                  interfaceName, slotIndex, subId,
                                  snmpCompletionHandler);
            }
            else
            {
                messages::propertyMissing(asyncResp->res, "SNMP/TrapCommunity");
                return;
            }
        }
        else
        {
            if (protocol == "SNMPv3" && url->has_userinfo() == false)
            {
                messages::propertyValueFormatError(asyncResp->res, destUrl,
                                                   "Destination");
                return;
            }

            addSnmpTrapClient(
                asyncResp, url->host_address(), url->port_number(), protocol,
                url->user(), subValue, trapCommunity.value_or(""),
                interfaceName, slotIndex, subId, snmpCompletionHandler);
        }
        return;
    }

    if (EventServiceManager::getInstance().isDuplicateDestination(
            normalizedUrl))
    {
        messages::resourceAlreadyExists(asyncResp->res, "EventDestination",
                                        "Destination", normalizedUrl);
        return;
    }

    std::string id;
    EventServiceManager::getInstance().addPushSubscription(subValue, id);

    getEventServiceSubscriptionIdInfo(asyncResp, id);
    asyncResp->res.result(boost::beast::http::status::created);
    asyncResp->res.addHeader("Location",
                             "/redfish/v1/EventService/Subscriptions/" + id);

    if (subValue->userSub->sendHeartbeat)
    {
        subValue->scheduleNextHeartbeatEvent();
    }
}

void handleEventServiceSubscriptionPostCollection(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    handleEventServiceSubscriptionPostMember(app, req, asyncResp, "", false);
}

inline void requestRoutesEventDestinationCollection(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/EventService/Subscriptions/")
        .privileges(redfish::privileges::getEventDestinationCollection)
        .methods(
            boost::beast::http::verb::
                get)([&app](
                         const crow::Request& req,
                         const std::shared_ptr<bmcweb::AsyncResp>& asyncResp) {
            if (!redfish::setUpRedfishRoute(app, req, asyncResp))
            {
                return;
            }
            asyncResp->res.jsonValue["@odata.type"] =
                "#EventDestinationCollection.EventDestinationCollection";
            asyncResp->res.jsonValue["@odata.id"] =
                "/redfish/v1/EventService/Subscriptions";
            asyncResp->res.jsonValue["Name"] = "Event LAN Destinations";
            asyncResp->res.jsonValue["Description"] =
                "Collection of SNMP and SMTP trap destinations on EthernetInterface";

            // Collect sync IDs up-front; the D-Bus callback builds the
            // complete Members array in one pass.
            std::vector<std::string> subscripIds =
                EventServiceManager::getInstance().getAllIDs();
            std::vector<std::string> kafkaIds =
                KafkaManager::getInstance().getAllIDs();

            constexpr std::array<std::string_view, 1> interfaces = {
                snmpLanParamConfigIface};
            dbus::utility::getSubTreePaths(
                std::string(snmpAlertManagerRoot), 0, interfaces,
                [asyncResp, subscripIds = std::move(subscripIds),
                 kafkaIds = std::move(kafkaIds)](
                    const boost::system::error_code& ec,
                    const dbus::utility::MapperGetSubTreePathsResponse&
                        dbusPaths) {
                    if (ec)
                    {
                        BMCWEB_LOG_ERROR(
                            "Failed to enumerate SNMP subscription interfaces: {}",
                            ec);
                        return;
                    }

                    nlohmann::json& members =
                        asyncResp->res.jsonValue["Members"] =
                            nlohmann::json::array();

                    // Redfish push subscriptions (non-eth)
                    for (const std::string& id : subscripIds)
                    {
                        if (!id.starts_with("eth"))
                        {
                            nlohmann::json::object_t member;
                            member["@odata.id"] = boost::urls::format(
                                "/redfish/v1/EventService/Subscriptions/{}",
                                id);
                            members.emplace_back(std::move(member));
                        }
                    }

                    // Kafka subscriptions
                    for (const std::string& id : kafkaIds)
                    {
                        nlohmann::json::object_t member;
                        member["@odata.id"] =
                            "/redfish/v1/EventService/Subscriptions/" + id;
                        members.emplace_back(std::move(member));
                    }

                    // SNMP eth slot subscriptions
                    for (const std::string& path : dbusPaths)
                    {
                        if (!path.starts_with(
                                snmpInterfacePathPrefix)) // f_find menthod
                        {
                            continue;
                        }

                        const std::string interfaceName = path.substr(
                            std::string_view(snmpInterfacePathPrefix).size());
                        if (!interfaceName.starts_with("eth"))
                        {
                            continue;
                        }

                        for (size_t slotId = 0;
                             slotId < snmpSubscriptionSlotCount; ++slotId)
                        {
                            nlohmann::json::object_t member;
                            member["@odata.id"] = boost::urls::format(
                                "/redfish/v1/EventService/Subscriptions/{}_{}",
                                interfaceName, slotId);
                            members.emplace_back(std::move(member));
                        }
                    }

                    asyncResp->res.jsonValue["Members@odata.count"] =
                        members.size();
                });
        });

    BMCWEB_ROUTE(app, "/redfish/v1/EventService/Subscriptions/")
        .privileges(redfish::privileges::postEventDestinationCollection)
        .methods(boost::beast::http::verb::post)(
            [&app](const crow::Request& req,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp) {
                handleEventServiceSubscriptionPostCollection(app, req,
                                                             asyncResp);
            });
}

bool isConfigureManager(const crow::Request& req)
{
    Privileges effectiveUserPrivileges =
        redfish::getUserPrivileges(*req.session);
    return effectiveUserPrivileges.isSupersetOf({"ConfigureManager"});
}

bool isConfigureManagerOrSelf(const crow::Request& req,
                              const std::shared_ptr<Subscription>& subValue)
{
    if (!isConfigureManager(req))
    {
        // If the user does not have Configure manager privilege
        // then the user must be an Operator (i.e. Configure
        // Components and Self)
        // We need to ensure that the User is the actual owner of
        // the Subscription being patched
        // This also supports backward compatibility as subscription
        // owner would be empty which would not be equal to current
        // user, enabling only Admin to be able to patch the
        // Subscription

        if (req.session == nullptr || req.session->username.empty())
        {
            BMCWEB_LOG_ERROR(
                "Insufficient Privilege. Request Session Undefined");
            return false;
        }

        if (subValue->userSub->owner != req.session->username)
        {
            BMCWEB_LOG_ERROR(
                "Insufficient Privilege. User is not the owner of this Subscription");
            return false;
        }
    }
    return true;
}

inline bool validAuthProtocol(std::optional<std::string> authProtocol)
{
    if (authProtocol == "SHA-256" || authProtocol == "SHA-384" ||
        authProtocol == "SHA-512" || authProtocol == "SHA")
        return true;
    else
        return false;
}

inline void requestRoutesEventDestination(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/EventService/Subscriptions/<str>/")
        .privileges(redfish::privileges::getEventDestination)
        .methods(boost::beast::http::verb::get)(
            [&app](const crow::Request& req,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                   const std::string& param) {
                if (!redfish::setUpRedfishRoute(app, req, asyncResp))
                {
                    return;
                }
                if (membersResponsePost(req, asyncResp, param) ==
                    membersResponse::postNotAllowed)
                {
                    return;
                }
                asyncResp->res.addHeader("Allow", "GET, PATCH, DELETE");
                getEventServiceSubscriptionIdInfo(asyncResp, param);
            });

    BMCWEB_ROUTE(app, "/redfish/v1/EventService/Subscriptions/<str>/")
        .privileges(redfish::privileges::patchEventDestination)
        .methods(
            boost::beast::http::verb::
                patch)([&app](
                           const crow::Request& req,
                           const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                           const std::string& param) {
            if (!redfish::setUpRedfishRoute(app, req, asyncResp))
            {
                return;
            }
            if (membersResponsePost(req, asyncResp, param) ==
                membersResponse::postNotAllowed)
            {
                return;
            }
            const bool isSnmpEthEntry = param.starts_with("eth");

            std::shared_ptr<Subscription> subValue;
            if (!isSnmpEthEntry)
            {
                subValue =
                    EventServiceManager::getInstance().getSubscription(param);
            }

            if (subValue == nullptr && !isSnmpEthEntry)
            {
                // Lookup in Kafka subscriptions
                KafkaManager::getInstance().updateSubscription(req, param,
                                                               asyncResp);
                return;
            }

            if (!isSnmpEthEntry && !isConfigureManagerOrSelf(req, subValue))
            {
                messages::insufficientPrivilege(asyncResp->res);
                return;
            }

            if (isSnmpEthEntry && !isConfigureManager(req))
            {
                messages::insufficientPrivilege(asyncResp->res);
                return;
            }

            std::optional<std::string> destination;
            std::optional<std::string> protocol;
            std::optional<nlohmann::json> snmpObj;
            std::optional<std::string> trapCommunity;
            std::optional<std::string> smtpUserName;

            if (isSnmpEthEntry)
            {
                std::optional<std::string> vId;
                std::optional<std::string> name;
                std::optional<std::string> context;
                std::optional<std::string> eventFormatType2;
                std::optional<std::string> subscriptionType;

                if (!json_util::readJsonPatch(               //
                        req, asyncResp->res,                 //
                        "Destination", destination,          //
                        "Protocol", protocol,                //
                        "SNMP", snmpObj,                     //
                        "Oem/Ami/UserName", smtpUserName,    //
                        "Id", vId,                           //
                        "Name", name,                        //
                        "Context", context,                  //
                        "EventFormatType", eventFormatType2, //
                        "SubscriptionType", subscriptionType //
                        ))
                {
                    return;
                }

                bool hasReadOnlyError = false;
                if (vId)
                {
                    messages::propertyNotWritable(asyncResp->res, "Id");
                    hasReadOnlyError = true;
                }
                if (name)
                {
                    messages::propertyNotWritable(asyncResp->res, "Name");
                    hasReadOnlyError = true;
                }
                if (context)
                {
                    messages::propertyNotWritable(asyncResp->res, "Context");
                    hasReadOnlyError = true;
                }
                if (eventFormatType2)
                {
                    messages::propertyNotWritable(asyncResp->res,
                                                  "EventFormatType");
                    hasReadOnlyError = true;
                }
                if (subscriptionType)
                {
                    messages::propertyNotWritable(asyncResp->res,
                                                  "SubscriptionType");
                    hasReadOnlyError = true;
                }
                if (hasReadOnlyError)
                {
                    return;
                }
                withValidatedSnmpSubscriptionEntry(
                    asyncResp, param,
                    [asyncResp, param, protocol, smtpUserName, snmpObj,
                     trapCommunity, destination](
                        const SnmpSubscriptionEntryInfo& entryInfo) mutable {
                        if (!protocol || protocol->empty())
                        {
                            messages::propertyMissing(asyncResp->res,
                                                      "Protocol");
                            return;
                        }

                        if ((*protocol != "SNMPv1") &&
                            (*protocol != "SNMPv2c") &&
                            (*protocol != "SNMPv3") && (*protocol != "SMTP"))
                        {
                            messages::propertyValueNotInList(
                                asyncResp->res, *protocol, "Protocol");
                            return;
                        }

                        if (*protocol != "SMTP" && smtpUserName.has_value())
                        {
                            messages::propertyUnknown(asyncResp->res,
                                                      "Oem/Ami/UserName");
                            return;
                        }

                        if (*protocol == "SNMPv1" || *protocol == "SNMPv2c")
                        {
                            if (!snmpObj || snmpObj->empty() ||
                                !json_util::readJson(*snmpObj, asyncResp->res,
                                                     "TrapCommunity",
                                                     trapCommunity))
                            {
                                messages::propertyMissing(asyncResp->res,
                                                          "SNMP/TrapCommunity");
                                return;
                            }

                            if (!trapCommunity || trapCommunity->empty())
                            {
                                messages::propertyMissing(asyncResp->res,
                                                          "SNMP/TrapCommunity");
                                return;
                            }
                        }

                        auto channelNumber = getChannelNumberFromInterface(
                            entryInfo.interfaceName);
                        if (!channelNumber)
                        {
                            messages::resourceNotFound(asyncResp->res,
                                                       "EthernetInterface",
                                                       entryInfo.interfaceName);
                            return;
                        }

                        if (*protocol == "SMTP")
                        {
                            if (!smtpUserName || smtpUserName->empty())
                            {
                                messages::propertyMissing(asyncResp->res,
                                                          "UserName");
                                return;
                            }

                            auto smtpCompletionHandler =
                                [asyncResp, param](bool success) {
                                    if (!success)
                                    {
                                        messages::internalError(asyncResp->res);
                                        return;
                                    }
                                    getEventServiceSubscriptionIdInfo(asyncResp,
                                                                      param);
                                };

                            auto subId = std::make_shared<std::string>();
                            std::shared_ptr<Subscription> nullSub;

                            addSnmpTrapClient(
                                asyncResp, "0.0.0.0", 0, *protocol,
                                *smtpUserName, nullSub, "",
                                entryInfo.interfaceName,
                                static_cast<int>(entryInfo.slotIndex), subId,
                                smtpCompletionHandler);
                            return;
                        }

                        if (!destination || destination->empty())
                        {
                            messages::propertyMissing(asyncResp->res,
                                                      "Destination");
                            return;
                        }

                        std::string normalizedDestination =
                            normalizeSnmpIpv6Url(*destination);
                        boost::system::result<boost::urls::url> parsedUrl =
                            boost::urls::parse_absolute_uri(
                                normalizedDestination);
                        if (!parsedUrl)
                        {
                            messages::propertyValueFormatError(
                                asyncResp->res, *destination, "Destination");
                            return;
                        }

                        parsedUrl->normalize();
                        crow::utility::setProtocolDefaults(*parsedUrl,
                                                           *protocol);
                        crow::utility::setPortDefaults(*parsedUrl);

                        if (parsedUrl->path().empty())
                        {
                            parsedUrl->set_path("/");
                        }

                        auto snmpCompletionHandler = [asyncResp,
                                                      param](bool success) {
                            if (!success)
                            {
                                messages::internalError(asyncResp->res);
                                return;
                            }
                            getEventServiceSubscriptionIdInfo(asyncResp, param);
                        };

                        const std::string userName =
                            parsedUrl->has_userinfo()
                                ? std::string(parsedUrl->user())
                                : "";
                        auto subId = std::make_shared<std::string>();
                        std::shared_ptr<Subscription> nullSub;

                        addSnmpTrapClient(
                            asyncResp, parsedUrl->host_address(),
                            parsedUrl->port_number(), *protocol, userName,
                            nullSub, trapCommunity.value_or(""),
                            entryInfo.interfaceName,
                            static_cast<int>(entryInfo.slotIndex), subId,
                            snmpCompletionHandler);
                    });
                return;
            }

            std::optional<std::string> context;
            std::optional<std::string> retryPolicy;
            std::optional<bool> sendHeartbeat;
            std::optional<uint64_t> hbIntervalMinutes;
            std::optional<bool> verifyCertificate;
            std::optional<std::vector<nlohmann::json::object_t>> headers;
            std::optional<std::string> vId;
            std::optional<std::string> name;
            std::optional<std::string> eventFormatType2;
            std::optional<std::string> subscriptionType;

            if (!json_util::readJsonPatch(                         //
                    req, asyncResp->res,                           //
                    "Destination", destination,                    //
                    "Protocol", protocol,                          //
                    "SNMP", snmpObj,                               //
                    "Context", context,                            //
                    "DeliveryRetryPolicy", retryPolicy,            //
                    "HeartbeatIntervalMinutes", hbIntervalMinutes, //
                    "HttpHeaders", headers,                        //
                    "SendHeartbeat", sendHeartbeat,                //
                    "VerifyCertificate", verifyCertificate,        //
                    "Id", vId,                                     //
                    "Name", name,                                  //
                    "EventFormatType", eventFormatType2,           //
                    "SubscriptionType", subscriptionType           //
                    ))
            {
                return;
            }

            bool hasReadOnlyError = false;
            if (vId)
            {
                messages::propertyNotWritable(asyncResp->res, "Id");
                hasReadOnlyError = true;
            }
            if (name)
            {
                messages::propertyNotWritable(asyncResp->res, "Name");
                hasReadOnlyError = true;
            }
            if (eventFormatType2)
            {
                messages::propertyNotWritable(asyncResp->res,
                                              "EventFormatType");
                hasReadOnlyError = true;
            }
            if (subscriptionType)
            {
                messages::propertyNotWritable(asyncResp->res,
                                              "SubscriptionType");
                hasReadOnlyError = true;
            }
            if (destination)
            {
                messages::propertyNotWritable(asyncResp->res, "Destination");
                hasReadOnlyError = true;
            }
            if (hasReadOnlyError)
            {
                return;
            }

            std::string_view snmpTrapId = param.substr(4);
            sdbusplus::message::object_path snmpPath =
                sdbusplus::message::object_path(
                    "/xyz/openbmc_project/PefAlertManager/" +
                    std::string(snmpTrapId));

            if (context)
            {
                subValue->userSub->customText = *context;
            }

            if (headers)
            {
                boost::beast::http::fields fields;
                for (const nlohmann::json::object_t& headerChunk : *headers)
                {
                    for (const auto& it : headerChunk)
                    {
                        const std::string* value =
                            it.second.get_ptr<const std::string*>();
                        if (value == nullptr)
                        {
                            messages::propertyValueFormatError(
                                asyncResp->res, it.second,
                                "HttpHeaders/" + it.first);
                            return;
                        }
                        fields.set(it.first, *value);
                    }
                }
                subValue->userSub->httpHeaders = std::move(fields);
            }

            if (retryPolicy)
            {
                if (std::ranges::find(supportedRetryPolicies, *retryPolicy) ==
                    supportedRetryPolicies.end())
                {
                    messages::propertyValueNotInList(
                        asyncResp->res, *retryPolicy, "DeliveryRetryPolicy");
                    return;
                }
                subValue->userSub->retryPolicy = *retryPolicy;
            }

            if (sendHeartbeat)
            {
                subValue->userSub->sendHeartbeat = *sendHeartbeat;
            }
            if (hbIntervalMinutes)
            {
                if (*hbIntervalMinutes < 1 || *hbIntervalMinutes > 65535)
                {
                    messages::propertyValueOutOfRange(
                        asyncResp->res, *hbIntervalMinutes,
                        "HeartbeatIntervalMinutes");
                    return;
                }
                subValue->userSub->hbIntervalMinutes = *hbIntervalMinutes;
            }

            if (hbIntervalMinutes || sendHeartbeat)
            {
                // if Heartbeat interval or send heart were changed, cancel
                // the heartbeat timer if running and start a new heartbeat
                // if needed
                subValue->heartbeatParametersChanged();
            }

            if (verifyCertificate)
            {
                subValue->userSub->verifyCertificate = *verifyCertificate;
            }

            EventServiceManager::getInstance().updateSubscription(param);
            getEventServiceSubscriptionIdInfo(asyncResp, param);
            asyncResp->res.result(boost::beast::http::status::ok);
        });
    BMCWEB_ROUTE(app, "/redfish/v1/EventService/Subscriptions/<str>/")
        .privileges(redfish::privileges::deleteEventDestination)
        .methods(boost::beast::http::verb::delete_)(
            [&app](const crow::Request& req,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                   const std::string& param) {
                if (!redfish::setUpRedfishRoute(app, req, asyncResp))
                {
                    return;
                }
                if (membersResponsePost(req, asyncResp, param) ==
                    membersResponse::postNotAllowed)
                {
                    return;
                }
                if (param.starts_with("eth"))
                {
                    if (!isConfigureManager(req))
                    {
                        messages::insufficientPrivilege(asyncResp->res);
                        return;
                    }
                    deleteSnmpTrapClient(asyncResp, param);
                    return;
                }

                std::shared_ptr<Subscription> subValue =
                    EventServiceManager::getInstance().getSubscription(param);
                if (subValue == nullptr)
                {
                    // Lookup in Kafka subscription.
                    KafkaManager::getInstance().deleteSubscription(param,
                                                                   asyncResp);
                    return;
                }

                if (!isConfigureManagerOrSelf(req, subValue))
                {
                    messages::insufficientPrivilege(asyncResp->res);
                    return;
                }

                if (EventServiceManager::getInstance().deleteSubscription(
                        param))
                {
                    asyncResp->res.result(
                        boost::beast::http::status::no_content);
                }
                else
                {
                    messages::resourceNotFound(asyncResp->res, "Subscriptions",
                                               param);
                }
            });

    BMCWEB_ROUTE(
        app,
        "/redfish/v1/EventService/Subscriptions/<str>/Actions/Oem/AmiEventDestination.SendTestAlert/")
        .privileges(redfish::privileges::postTestEventDestination)
        .methods(boost::beast::http::verb::post)(
            [&app](const crow::Request& req,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                   const std::string& param) {
                if (!redfish::setUpRedfishRoute(app, req, asyncResp))
                {
                    return;
                }

                withValidatedSnmpSubscriptionEntry(
                    asyncResp, param,
                    [asyncResp](const SnmpSubscriptionEntryInfo& entryInfo) {
                        auto channelNumber = getChannelNumberFromInterface(
                            entryInfo.interfaceName);
                        if (!channelNumber)
                        {
                            messages::resourceNotFound(asyncResp->res,
                                                       "EthernetInterface",
                                                       entryInfo.interfaceName);
                            return;
                        }

                        int slotIndex = static_cast<int>(entryInfo.slotIndex);
                        verifySnmpSubscriptionConfiguration(
                            asyncResp, entryInfo.interfaceName, slotIndex,
                            [asyncResp, channel = *channelNumber,
                             slotIndex](bool isConfigured) {
                                if (!isConfigured)
                                {
                                    return;
                                }

                                const auto snmpTestResult = runSnmpTrapTest(
                                    channel, static_cast<uint8_t>(slotIndex));

                                if (!snmpTestResult)
                                {
                                    messages::internalError(asyncResp->res);
                                    return;
                                }

                                if (!(*snmpTestResult))
                                {
                                    messages::operationFailed(asyncResp->res);
                                    return;
                                }

                                asyncResp->res.result(
                                    boost::beast::http::status::no_content);
                            });
                    });
            });

    BMCWEB_ROUTE(
        app,
        "/redfish/v1/EventService/Subscriptions/<str>/SendTestAlertActionInfo/")
        .privileges(redfish::privileges::getActionInfo)
        .methods(
            boost::beast::http::verb::
                get)([&app](const crow::Request& req,
                            const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                            const std::string& param) {
            if (!redfish::setUpRedfishRoute(app, req, asyncResp))
            {
                return;
            }

            withValidatedSnmpSubscriptionEntry(
                asyncResp, param,
                [asyncResp,
                 param](const SnmpSubscriptionEntryInfo& /*entryInfo*/) {
                    asyncResp->res.jsonValue["@odata.type"] =
                        json_util::odataType("ActionInfo");
                    asyncResp->res.jsonValue["@odata.id"] = boost::urls::format(
                        "/redfish/v1/EventService/Subscriptions/{}/SendTestAlertActionInfo",
                        param);
                    asyncResp->res.jsonValue["Name"] =
                        "SendTestAlert Action Info";
                    asyncResp->res.jsonValue["Id"] = "SendTestAlertActionInfo";
                    asyncResp->res.jsonValue["Description"] =
                        "This action is used to send a test alert for the subscription.";
                    asyncResp->res.jsonValue["Parameters"] =
                        nlohmann::json::array();
                });
        });
}

} // namespace redfish
