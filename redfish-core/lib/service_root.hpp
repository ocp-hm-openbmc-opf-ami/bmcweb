// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
// SPDX-FileCopyrightText: Copyright 2018 Intel Corporation
#pragma once

#include "bmcweb_config.h"

#include "app.hpp"
#include "async_resp.hpp"
#include "http_request.hpp"
#include "persistent_data.hpp"
#include "query.hpp"
#include "registries/privilege_registry.hpp"
#include "utils/json_utils.hpp"
#include "utils/manager_utils.hpp"

#include <boost/beast/http/field.hpp>
#include <boost/beast/http/verb.hpp>
#include <boost/url/format.hpp>
#include <nlohmann/json.hpp>

#include <functional>
#include <memory>
#include <string>

namespace redfish
{

inline void handleServiceRootHead(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/ServiceRoot/ServiceRoot.json>; rel=describedby");
}

inline void handleServiceRootGetImpl(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/ServiceRoot/ServiceRoot.json>; rel=describedby");

    std::string uuid = persistent_data::getConfig().systemUuid;
    asyncResp->res.jsonValue["@odata.type"] =
        json_util::odataType("ServiceRoot");
    asyncResp->res.jsonValue["@odata.id"] = "/redfish/v1";
    asyncResp->res.jsonValue["Id"] = "RootService";
    asyncResp->res.jsonValue["Name"] = "Root Service";
    asyncResp->res.jsonValue["Description"] = "Root Service";
    asyncResp->res.jsonValue["RedfishVersion"] = "1.17.0";
    asyncResp->res.jsonValue["Links"]["Sessions"]["@odata.id"] =
        "/redfish/v1/SessionService/Sessions";
    asyncResp->res.jsonValue["AccountService"]["@odata.id"] =
        "/redfish/v1/AccountService";
    asyncResp->res.jsonValue["Vendor"] = BMCWEB_VENDOR_NAME;
    if constexpr (BMCWEB_REDFISH_AGGREGATION)
    {
        asyncResp->res.jsonValue["AggregationService"]["@odata.id"] =
            "/redfish/v1/AggregationService";
    }
    asyncResp->res.jsonValue["Chassis"]["@odata.id"] = "/redfish/v1/Chassis";
    asyncResp->res.jsonValue["JsonSchemas"]["@odata.id"] =
        "/redfish/v1/JsonSchemas";
    asyncResp->res.jsonValue["Managers"]["@odata.id"] = "/redfish/v1/Managers";
    asyncResp->res.jsonValue["SessionService"]["@odata.id"] =
        "/redfish/v1/SessionService";
#ifndef ONETREE_PSM
    asyncResp->res.jsonValue["Systems"]["@odata.id"] = "/redfish/v1/Systems";
#endif

#ifdef ONETREE_FABRIC
    asyncResp->res.jsonValue["Fabrics"]["@odata.id"] = "/redfish/v1/Fabrics";
#endif
    asyncResp->res.jsonValue["Registries"]["@odata.id"] =
        "/redfish/v1/Registries";
    asyncResp->res.jsonValue["UpdateService"]["@odata.id"] =
        "/redfish/v1/UpdateService";
    asyncResp->res.jsonValue["UUID"] = uuid;
    asyncResp->res.jsonValue["CertificateService"]["@odata.id"] =
        "/redfish/v1/CertificateService";
    asyncResp->res.jsonValue["Tasks"]["@odata.id"] = "/redfish/v1/TaskService";
    asyncResp->res.jsonValue["EventService"]["@odata.id"] =
        "/redfish/v1/EventService";
    asyncResp->res.jsonValue["TelemetryService"]["@odata.id"] =
        "/redfish/v1/TelemetryService";
    manager_utils::getServiceIdentification(asyncResp, true);

#if (!defined(ONETREE_RM)) && (!defined(ONETREE_PSM))
    asyncResp->res.jsonValue["Cables"]["@odata.id"] = "/redfish/v1/Cables";
#endif
#if (!defined(ONETREE_RM)) && (!defined(ONETREE_PSM))
    asyncResp->res.jsonValue["Oem"]["Ami"]["PefService"] = {
        {"@odata.id", "/redfish/v1/Oem/Ami/PefService"}};
#if (ONETREE_INTELSIPACK)
    asyncResp->res.jsonValue["Oem"]["Intel"]["@odata.type"] =
        json_util::odataType("OemServiceRoot", "Intel");
    asyncResp->res.jsonValue["Oem"]["Intel"]["@odata.id"] =
        "/redfish/v1/#Oem/Intel";
    asyncResp->res.jsonValue["Oem"]["Intel"]["CupsService"] = {
        {"@odata.id", "/redfish/v1/Oem/Intel/CupsService"}};
#endif
    asyncResp->res.jsonValue["Oem"]["Ami"]["@odata.type"] =
        json_util::odataType("AmiServiceRoot", "AmiServiceRoot");
    asyncResp->res.jsonValue["Oem"]["Ami"]["@odata.id"] =
        "/redfish/v1/#Oem/Ami";
#ifdef ONETREE_BRCMPCIESW
    asyncResp->res.jsonValue["Oem"]["Ami"]["PcieSwitch"] = {
        {"@odata.id", "/redfish/v1/Oem/Ami/PcieSwitch"}};
#endif
    asyncResp->res.jsonValue["Oem"]["Ami"]["LicenseControl"] = {
        {"@odata.id", "/redfish/v1/Oem/Ami/LicenseControl"}};

#ifdef ONETREE_ACD
    asyncResp->res.jsonValue["Oem"]["Ami"]["AutonomousCrashDump"]["@odata.id"] =
        "/redfish/v1/Oem/Ami/AutonomousCrashDump";
#endif

#ifdef ONETREE_ASD
    asyncResp->res.jsonValue["Oem"]["Ami"]["AtScaleDebug"]["@odata.id"] =
        "/redfish/v1/Oem/Ami/AtScaleDebug";
#endif

#if BMCWEB_AMI_REDEBUG_MACRO
    asyncResp->res.jsonValue["Oem"]["Ami"]["AmdReDebug"]["@odata.id"] =
        "/redfish/v1/Oem/Ami/AmdReDebug";
#endif

#if BMCWEB_AMI_CONTROLS_MACRO
    asyncResp->res.jsonValue["Oem"]["Ami"]["Controls"]["@odata.id"] =
        "/redfish/v1/Oem/Ami/Controls";
    asyncResp->res.jsonValue["Oem"]["Ami"]["ControlInputs"]["@odata.id"] =
        "/redfish/v1/Oem/Ami/ControlInputs";
    asyncResp->res.jsonValue["Oem"]["Ami"]["ControlOutputs"]["@odata.id"] =
        "/redfish/v1/Oem/Ami/ControlOutputs";
#endif

#if BMCWEB_AMI_THERMALEQUIPMENT_MACRO
    asyncResp->res.jsonValue["ThermalEquipment"]["@odata.id"] =
        "/redfish/v1/ThermalEquipment";
#endif

#endif
#ifndef ONETREE_PSM
    asyncResp->res.jsonValue["Links"]["ManagerProvidingService"]["@odata.id"] =
        boost::urls::format("/redfish/v1/Managers/{}",
                            BMCWEB_REDFISH_MANAGER_URI_NAME);
#endif
#ifdef ONETREE_NVIDIASIPACK
    asyncResp->res.jsonValue["ComponentIntegrity"]["@odata.id"] =
        "/redfish/v1/ComponentIntegrity";
#endif

    nlohmann::json& protocolFeatures =
        asyncResp->res.jsonValue["ProtocolFeaturesSupported"];
    protocolFeatures["ExcerptQuery"] = false;

    protocolFeatures["ExpandQuery"]["ExpandAll"] =
        BMCWEB_INSECURE_ENABLE_REDFISH_QUERY;
    // This is the maximum level defined in ServiceRoot.v1_13_0.json
#if BMCWEB_INSECURE_ENABLE_REDFISH_QUERY || defined(ONETREE_PSM)
    protocolFeatures["ExpandQuery"]["MaxLevels"] = 6;
#endif
    protocolFeatures["ExpandQuery"]["Levels"] =
        BMCWEB_INSECURE_ENABLE_REDFISH_QUERY;
    protocolFeatures["ExpandQuery"]["Links"] =
        BMCWEB_INSECURE_ENABLE_REDFISH_QUERY;
    protocolFeatures["ExpandQuery"]["NoLinks"] =
        BMCWEB_INSECURE_ENABLE_REDFISH_QUERY;
    protocolFeatures["FilterQuery"] = BMCWEB_INSECURE_ENABLE_REDFISH_QUERY;
    protocolFeatures["OnlyMemberQuery"] = true;
    protocolFeatures["SelectQuery"] = true;
    protocolFeatures["DeepOperations"]["DeepPOST"] = false;
    protocolFeatures["DeepOperations"]["DeepPATCH"] = false;
    protocolFeatures["TopSkipQuery"] = true;
}
inline void handleServiceRootGet(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    handleServiceRootGetImpl(asyncResp);
}

inline void requestRoutesServiceRoot(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/")
        .privileges(redfish::privileges::headServiceRoot)
        .methods(boost::beast::http::verb::head)(
            std::bind_front(handleServiceRootHead, std::ref(app)));
    BMCWEB_ROUTE(app, "/redfish/v1/")
        .privileges(redfish::privileges::getServiceRoot)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleServiceRootGet, std::ref(app)));
}

} // namespace redfish
