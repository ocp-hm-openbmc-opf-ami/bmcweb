// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
// SPDX-FileCopyrightText: Copyright 2018 Intel Corporation
#pragma once

#include "bmcweb_config.h"

#include "app.hpp"
#include "async_resp.hpp"
#include "error_messages.hpp"
#include "http_request.hpp"
#include "query.hpp"
#include "registries/privilege_registry.hpp"
#include "utils/eventlog_utils.hpp"
#include "utils/query_param.hpp"

#include <boost/beast/http/field.hpp>
#include <boost/beast/http/status.hpp>
#include <boost/beast/http/verb.hpp>
#include <boost/system/linux_error.hpp>
#include <boost/url/format.hpp>
#include <boost/url/url.hpp>
#include <sdbusplus/message.hpp>
#include <sdbusplus/message/native_types.hpp>
#include <sdbusplus/unpack_properties.hpp>

#include <string>

namespace redfish
{

inline void handleSystemsLogServiceEventLogLogEntryCollection(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    query_param::QueryCapabilities capabilities = {
        .canDelegateTop = true,
        .canDelegateSkip = true,
    };
    query_param::Query delegatedQuery;
    if (!redfish::setUpRedfishRouteWithDelegation(app, req, asyncResp,
                                                  delegatedQuery, capabilities))
    {
        return;
    }
    if constexpr (BMCWEB_EXPERIMENTAL_REDFISH_MULTI_COMPUTER_SYSTEM)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }
    if (!system_utils::validateSystemName(asyncResp, systemName))
    {
        return;
    }

    eventlog_utils::
        handleSystemsAndManagersLogServiceEventLogLogEntryCollection(
            asyncResp, delegatedQuery,
            eventlog_utils::LogServiceParent::Systems);
}

inline void handleSystemsLogServiceEventLogEntriesGet(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName, const std::string& param)
{
    asyncResp->res.clearHeader(boost::beast::http::field::allow);
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if constexpr (BMCWEB_EXPERIMENTAL_REDFISH_MULTI_COMPUTER_SYSTEM)
    {
        messages::resourceNotFound(asyncResp->res, "ComputerSystem",
                                   systemName);
        return;
    }
    if (!system_utils::validateSystemName(asyncResp, systemName))
    {
        return;
    }
    if (!membersResponseGet(asyncResp, param, "LogEntryCollection"))
    {
        return;
    }
    asyncResp->res.addHeader("Allow", "GET");

    eventlog_utils::handleSystemsAndManagersLogServiceEventLogEntriesGet(
        asyncResp, param, eventlog_utils::LogServiceParent::Systems);
}

inline void handleSystemsLogServicesEventLogActionsClearPost(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& systemName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (!system_utils::validateSystemName(asyncResp, systemName))
    {
        return;
    }

    eventlog_utils::handleSystemsAndManagersLogServicesEventLogActionsClearPost(
        asyncResp);
}

inline void requestRoutesSystemsJournalEventLogEntryCollection(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/Systems/<str>/LogServices/EventLog/Entries/")
        .privileges(redfish::privileges::getLogEntryCollection)
        .methods(boost::beast::http::verb::get)(std::bind_front(
            handleSystemsLogServiceEventLogLogEntryCollection, std::ref(app)));
}

inline void requestRoutesSystemsJournalEventLogEntry(App& app)
{
    BMCWEB_ROUTE(
        app, "/redfish/v1/Systems/<str>/LogServices/EventLog/Entries/<str>/")
        .privileges(redfish::privileges::getLogEntry)
        .methods(boost::beast::http::verb::get)(std::bind_front(
            handleSystemsLogServiceEventLogEntriesGet, std::ref(app)));

    BMCWEB_ROUTE(app,
                 "/redfish/v1/Systems/<str>/LogServices/EventLog/Entries/<str>")
        .methods(boost::beast::http::verb::post,
                 boost::beast::http::verb::patch, boost::beast::http::verb::put,
                 boost::beast::http::verb::delete_)(
            [&app](const crow::Request& /* req */,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                   const std::string& /* systemName */,
                   const std::string& param) {
                asyncResp->res.clearHeader(boost::beast::http::field::allow);
                if (!membersResponseGet(asyncResp, param, "LogEntryCollection"))
                {
                    return;
                }
                asyncResp->res.addHeader("Allow", "GET");
                messages::operationNotAllowed(asyncResp->res);
            });
}

inline void requestRoutesSystemsJournalEventLogClear(App& app)
{
    BMCWEB_ROUTE(
        app,
        "/redfish/v1/Systems/<str>/LogServices/EventLog/Actions/LogService.ClearLog/")
        .privileges(redfish::privileges::
                        postLogServiceSubOverComputerSystemLogServiceCollection)
        .methods(boost::beast::http::verb::post)(std::bind_front(
            handleSystemsLogServicesEventLogActionsClearPost, std::ref(app)));
}
} // namespace redfish
