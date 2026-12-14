#include "event_service_manager.hpp"
#include "subscription.hpp"

#include <boost/url/url.hpp>

#include <string>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

using ::testing::Optional;
using ::testing::StrEq;

namespace redfish
{
static TestEvent createTestEvent()
{
    TestEvent testEvent;
    testEvent.eventGroupId = 1;
    testEvent.eventTimestamp = "2021-01";
    testEvent.message = "Test Message";
    testEvent.messageArgs = std::vector<std::string>{"arg1", "arg2"};
    testEvent.messageId = "Dummy message ID";
    testEvent.originOfCondition = "/redfish/v1/Chassis/GPU_SXM_1";
    testEvent.resolution = "custom resolution";
    testEvent.severity = "whatever";
    return testEvent;
}

TEST(EventServiceManager, submitTestEVent)
{
    try
    {
<<<<<<< HEAD
        boost::asio::io_context io;
        boost::urls::url url;
        auto userSubscription =
            std::make_shared<persistent_data::UserSubscription>();
        {
            auto sub =
                std::make_shared<Subscription>(userSubscription, url, io);
            TestEvent testEvent;
            EXPECT_TRUE(sub->sendTestEventLog(testEvent));
        }
        {
            auto sub =
                std::make_shared<Subscription>(userSubscription, url, io);
            TestEvent testEvent;
            testEvent.eventGroupId = 1;
            testEvent.eventId = "GPU-RST-RECOMM-EVENT";
=======
        boost::urls::url url;
        EventServiceManager& evt = EventServiceManager::getInstance();
        {
            TestEvent testEvent;
            EXPECT_TRUE(evt.sendTestEventLog(testEvent));
        }
        {
            TestEvent testEvent;
            testEvent.eventGroupId = 1;
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
            testEvent.eventTimestamp = "2021-01-01T00:00:00Z";
            testEvent.message = "Custom Message";
            testEvent.messageArgs =
                std::vector<std::string>{"GPU_SXM_1", "Restart Recommended"};
            testEvent.messageId = "Base.1.13.ResetRecommended";
            testEvent.originOfCondition = "/redfish/v1/Chassis/GPU_SXM_1";
            testEvent.resolution =
                "Reset the GPU at the next service window since the ECC errors are contained";
            testEvent.severity = "Informational";
<<<<<<< HEAD
            EXPECT_TRUE(sub->sendTestEventLog(testEvent));
        }
        {
            auto sub =
                std::make_shared<Subscription>(userSubscription, url, io);
            TestEvent testEvent = createTestEvent();

            bool result = sub->sendTestEventLog(testEvent);

            EXPECT_TRUE(result);
            if (testEvent.eventGroupId.has_value())
            {
                EXPECT_EQ(testEvent.eventGroupId.value(), 1);
            }
            if (testEvent.eventId.has_value())
            {
                EXPECT_EQ(testEvent.eventId.value(), "dummyEvent");
            }
            if (testEvent.eventTimestamp.has_value())
            {
                EXPECT_EQ(testEvent.eventTimestamp.value(), "2021-01");
            }
            if (testEvent.message.has_value())
            {
                EXPECT_EQ(testEvent.message.value(), "Test Message");
            }
            if (testEvent.messageArgs.has_value())
            {
                EXPECT_EQ(testEvent.messageArgs.value().size(), 2);
                EXPECT_EQ(testEvent.messageArgs.value()[0], "arg1");
                EXPECT_EQ(testEvent.messageArgs.value()[1], "arg2");
            }
            if (testEvent.messageId.has_value())
            {
                EXPECT_EQ(testEvent.messageId.value(), "Dummy message ID");
            }
            if (testEvent.originOfCondition.has_value())
            {
                EXPECT_EQ(testEvent.originOfCondition.value(),
                          "/redfish/v1/Chassis/GPU_SXM_1");
            }
            if (testEvent.resolution.has_value())
            {
                EXPECT_EQ(testEvent.resolution.value(), "custom resolution");
            }
            if (testEvent.severity.has_value())
            {
                EXPECT_EQ(testEvent.severity.value(), "whatever");
            }
=======
            EXPECT_TRUE(evt.sendTestEventLog(testEvent));
        }
        {
            TestEvent testEvent = createTestEvent();

            bool result = evt.sendTestEventLog(testEvent);

            EXPECT_TRUE(result);
            EXPECT_THAT(testEvent.eventGroupId, Optional(1));
            EXPECT_THAT(testEvent.eventTimestamp, Optional(StrEq("2021-01")));
            EXPECT_THAT(testEvent.message, Optional(StrEq("Test Message")));
            EXPECT_THAT(testEvent.messageId,
                        Optional(StrEq("Dummy message ID")));
            EXPECT_THAT(testEvent.originOfCondition,
                        Optional(StrEq("/redfish/v1/Chassis/GPU_SXM_1")));
            EXPECT_THAT(testEvent.resolution,
                        Optional(StrEq("custom resolution")));
            EXPECT_THAT(testEvent.severity, Optional(StrEq("whatever")));
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
        }
    }
    catch (const std::exception& e)
    {
        std::string_view msg = e.what();
        if (msg.find("cannot locate zone") != std::string_view::npos)
        {
            GTEST_SKIP() << "Timezone database not available: " << msg;
        }
        throw;
    }
}
} // namespace redfish
