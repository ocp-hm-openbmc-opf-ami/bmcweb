// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once

#include "http/http_request.hpp"
#include "http_utility.hpp"
#include "logging.hpp"
#include "str_utility.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

enum class JsonParseResult
{
    BadContentType,
    BadJsonData,
    Success,
};

inline bool isJsonContentType(std::string_view contentType)
{
    return http_helpers::getContentType(contentType) ==
           http_helpers::ContentType::JSON;
}

namespace details
{
class BmcwebSaxParse : public nlohmann::json::json_sax_t
{
  private:
#if NLOHMANN_JSON_VERSION_MAJOR > 3 ||                                         \
    (NLOHMANN_JSON_VERSION_MAJOR == 3 && NLOHMANN_JSON_VERSION_MINOR >= 12)
    nlohmann::detail::json_sax_dom_parser<
        nlohmann::json, nlohmann::detail::string_input_adapter_type>
        parser;
#else
    nlohmann::detail::json_sax_dom_parser<nlohmann::json> parser;
#endif
    int currentDepth = 0;
    constexpr static int maxDepth = 10;
    int totalValues = 0;
    constexpr static int maxValues = 500;

  public:
    BmcwebSaxParse(nlohmann::json& j) : parser(j, false) {}

    bool null() override
    {
        return ++totalValues <= maxValues && parser.null();
    }

    bool boolean(bool val) override
    {
        return ++totalValues <= maxValues && parser.boolean(val);
    }

    bool number_integer(std::int64_t val) override
    {
        return ++totalValues <= maxValues && parser.number_integer(val);
    }

    bool number_unsigned(std::uint64_t val) override
    {
        return ++totalValues <= maxValues && parser.number_unsigned(val);
    }

    bool number_float(double val, const std::string& str) override
    {
        return ++totalValues <= maxValues && parser.number_float(val, str);
    }

    bool string(std::string& val) override
    {
        return ++totalValues <= maxValues && parser.string(val);
    }

    bool start_object(std::size_t elements) override
    {
        return ++currentDepth <= maxDepth && ++totalValues <= maxValues &&
               parser.start_object(elements);
    }

    bool end_object() override
    {
        --currentDepth;
        return parser.end_object();
    }

    bool start_array(std::size_t elements) override
    {
        return ++currentDepth <= maxDepth && ++totalValues <= maxValues &&
               parser.start_array(elements);
    }

    bool end_array() override
    {
        --currentDepth;
        return parser.end_array();
    }

    bool key(std::string& val) override
    {
        return ++totalValues <= maxValues && parser.key(val);
    }

    bool binary(nlohmann::json::binary_t& val) override
    {
        return ++totalValues <= maxValues && parser.binary(val);
    }

    bool parse_error(std::size_t position, const std::string& lastToken,
                     const nlohmann::json::exception& ex) override
    {
        BMCWEB_LOG_WARNING(
            "Stopped parsing at position {}. Last token: {}. Exception: {}",
            position, lastToken, ex.what());
        return parser.parse_error(position, lastToken, ex);
    }
};
} // namespace details

inline std::optional<nlohmann::json> parseStringAsJson(std::string_view body)
{
    nlohmann::json jsonOut;
    if (body.size() > 1048576U)
    {
        BMCWEB_LOG_WARNING("Request body is too large");
        return std::nullopt;
    }
    details::BmcwebSaxParse sax(jsonOut);
    if (!nlohmann::json::sax_parse(body, &sax))
    {
        BMCWEB_LOG_WARNING("Failed to parse json in request");
        return std::nullopt;
    }
    return jsonOut;
}

inline JsonParseResult parseRequestAsJson(const crow::Request& req,
                                          nlohmann::json& jsonOut)
{
    if (!isJsonContentType(
            req.getHeaderValue(boost::beast::http::field::content_type)))
    {
        BMCWEB_LOG_WARNING("Failed to parse content type on request");
        if constexpr (!BMCWEB_INSECURE_IGNORE_CONTENT_TYPE)
        {
            return JsonParseResult::BadContentType;
        }
    }
    jsonOut = nlohmann::json::parse(req.body(), nullptr, false);
    if (jsonOut.is_discarded())
    {
        BMCWEB_LOG_WARNING("Failed to parse json in request");
        return JsonParseResult::BadJsonData;
    }

    return JsonParseResult::Success;
}
