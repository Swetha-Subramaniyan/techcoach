const { logInteraction } = require("../Services/interactionService");
const getConnection = require("../Models/database");

const ROUTE_FEATURE_MAP = {
    //Admin
    "DELETE /account/:id": "User Account Deleted",

    // Advanced Profile Links
    "POST /advancedLink": "Advanced Profile Link Added",
    "DELETE /advancedLink/:id": "Advanced Profile Link Deleted",

    // Advanced Profile
    "POST /data/advanced": "Advanced Profile Created",
    "PUT /data/advanced": "Advanced Profile Updated",

    // Authentication
    "POST /register": "User Registered",
    "POST /login": "Logged In",
    "POST /verify-otp": "User Email Verified",
    "GET /auth/google/callback": "Logged In",
    "GET /api/v1/auth/microsoft/callback": "Logged In",
    "POST /logout": "Logged Out",

    // Comments
    "POST /comments": "Comment Posted",
    "PUT /comments/:commentId": "Comment Updated",
    "POST /comments/reply": "Comment Replied",
    "DELETE /comments/:commentId": "Comment Deleted",
    "POST /comment": "Decision Shared With Comment",
    "PUT /comment/:commentId": "Shared Comment Updated",

    // Decision Groups
    "POST /decisiongroup": "Decision Group Created",
    "PUT /decisiongroup/:id": "Decision Group Updated",
    "DELETE /decisiongroup/:id": "Decision Group Deleted",

    // Decisions
    "POST /details": "Decision Created",
    "PUT /details/:id": "Decision Updated",
    "DELETE /details/:id": "Decision Deleted",

    // Microsoft Teams / Graph API
    "POST /callback": "Teams Callback Received",
    "POST /register-channel": "Teams Channel Registered",
    "POST /send-decision-card": "Decision Card Sent to Teams",

    // Stripe Webhooks
    "POST /webhook": "Stripe Webhook Processed",

    // Inner Circle / Group Management
    "POST /innerCircleCreation": "Inner Circle Created",
    "DELETE /removeMemberFromInner": "Inner Circle Member Removed",
    "PUT /addMemberInInnerCircle": "Inner Circle Member Added",
    "POST /shareDecisionInInnerCircle": "Decision Shared in Inner Circle",
    "PUT /acceptOrRejectInnerCircle": "Inner Circle Invitation Responded",

    // Inner Circle Comments
    "PUT /postCommentForDecision": "Decision Comment Posted",
    "DELETE /removeCommentsAdded": "Inner Circle Comment Deleted",
    "POST /postReplyComment": "Inner Circle Comment Replied",
    "PUT /editCommentsAdded": "Inner Circle Comment Updated",

    // Inner Circle Decision Sharing
    "POST /innerCircleDecisionShare": "Inner Circle Decision Shared",
    "POST /innerCirclePostComment": "Inner Circle Comment Posted",
    "POST /innerCirclePostReply": "Inner Circle Comment Replied",

    // Inner Circle Invitations
    "POST /innerCircleInvitation": "Inner Circle Invitation Sent",
    "POST /innerCircleAddInvitation": "Inner Circle Member Invitation Sent",

    // Skill / Profile Links
    "POST /link": "Skill Link Added",
    "POST /links": "Profile Link Added",
    "DELETE /link/:id": "Skill Link Deleted",
    "DELETE /links/:id": "Profile Link Deleted",

    // Decision Circle Management
    "POST /decisionCircleCreation": "Decision Circle Created",
    "DELETE /removeUsersFromGroup/:groupId/:userId": "Decision Circle Member Removed",
    "POST /sendDecisionCircleInvitation": "Decision Circle Invitation Sent",

    // Decision Circle Sharing
    "POST /decisionshareDecisionCircle": "Decision Shared in Decision Circle",

    // Decision Circle Comments
    "POST /decisionCirclePostComment": "Decision Circle Comment Posted",
    "POST /decisionCircleReplyComment": "Decision Circle Comment Replied",

    // PayPal Webhooks
    "POST /paypal": "PayPal Subscription Updated",

    // Skills
    "POST /": "Skill Added",
    "PUT /:id": "Skill Updated",
    "DELETE /:id": "Skill Deleted",
    "DELETE /": "All Skills Deleted",

    // PayPal Subscription
    "POST /create": "PayPal Subscription Created",
    "POST /confirm": "PayPal Subscription Confirmed",

    // PayPal One-Time Payment
    "POST /orders/create": "PayPal One-Time Order Created",
    "POST /orders/:orderId/capture": "PayPal One-Time Payment Captured",

    // Stripe Subscription
    "POST /create-checkout-session": "Stripe Subscription Checkout Created",
    "POST /create-cancellation-session": "Stripe Subscription Cancellation Requested",

    // Teams Notifications
    "POST /notify": "Teams Decision Notification Sent",
    "POST /notify-comment": "Teams Comment Notification Sent",
    "POST /notify-channel-decision": "Decision Circle Teams Channel Notification Sent",

    // General Profile
    "POST /data": "General Profile Created",
    "PUT /data": "General Profile Updated",
    "DELETE /data": "General Profile Deleted",
    "POST /migrate-google-to-microsoft": "Google Account Migrated to Microsoft",

};

function getFeature(req) {
    const routePath = req.route?.path;
    if (!routePath) return null;
    const key = `${req.method} ${routePath}`;
    return ROUTE_FEATURE_MAP[key] || null;
}

const interactionLogger = (req, res, next) => {
    const originalJson = res.json.bind(res);

    console.log(`Interaction Logger Middleware: ${req.method} ${req.originalUrl}`);

    res.json = (body) => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
            const feature = getFeature(req);

            if (feature) {
                const user = req.user || {};

                setImmediate(async () => {
                    let conn;

                    try {
                        if (!user.email) return;

                        conn = await getConnection();

                        const rows = await conn.query(
                            `SELECT displayName, username
               FROM techcoach_lite.techcoach_users
               WHERE email = ?
               LIMIT 1`,
                            [user.email]
                        );

                        if (!rows.length) return;

                        const dbUser = rows[0];

                        const username =
                            dbUser.displayName ||
                            dbUser.username ||
                            user.email;

                        await logInteraction({
                            userEmail: user.email,
                            username,
                            feature,
                        });

                    } catch (error) {
                        console.error("Interaction logging failed:", error);
                    } finally {
                        if (conn) conn.release();
                    }
                });
            }
        }

        return originalJson(body);
    };

    next();
};

async function logAuthInteraction(userEmail, feature) {
    if (!userEmail) return;

    let conn;

    try {
        conn = await getConnection();

        const rows = await conn.query(
            `SELECT displayName, username
             FROM techcoach_lite.techcoach_users
             WHERE email = ?
             LIMIT 1`,
            [userEmail]
        );

        if (!rows.length) return;

        const dbUser = rows[0];

        await logInteraction({
            userEmail,
            username: dbUser.displayName || dbUser.username || userEmail,
            feature
        });

    } catch (error) {
        console.error("Authentication interaction logging failed:", error);
    } finally {
        if (conn) conn.release();
    }
}

module.exports = { interactionLogger, logAuthInteraction };