// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/ami_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/base_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/certificate_service_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/eventlog_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/heartbeat_event_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/ipmi_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/nm_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/openbmc_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/resource_event_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/security_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/task_event_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/task_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries/telemetry_message_registry.hpp"

#ifdef ONETREE_RTP
// NOLINTNEXTLINE(misc-include-cleaner)
#include "ext/include/registries/ami_message_registry.hpp"
// NOLINTNEXTLINE(misc-include-cleaner)
#include "ext/include/registries/ami_certificate_service_message_registry.hpp"
#endif

#ifdef ONETREE_ACD
// NOLINTNEXTLINE(misc-include-cleaner)
#include "ext/include/registries/acd_service_message_registry.hpp"
#endif
