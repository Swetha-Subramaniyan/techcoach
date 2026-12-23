const JA_BASE_URL = process.env.JOURNEY_ANALYTICS_BASE_URL;
const JA_SERVICE_KEY = process.env.SERVICE_API_KEY;

const STATIC_PAYLOAD = {
  interaction_id: null,
  stage: "Application Events",
  status: "Captured",
  note: "",
  mentions: [],
  sendMentionEmail: false,
  products: ["DECISION COACH"],
  employees: [],
  projects: [],
};

async function logInteraction({ userEmail, username, feature }) {
  if (!userEmail || !username || !feature) return null;

  const payload = {
    ...STATIC_PAYLOAD,
    interactionDate: new Date().toISOString().slice(0, 10),
    user_email: userEmail,
    username,
    feature: [feature],
  };

  try {
    const res = await fetch(
      `${JA_BASE_URL}/api/v1/interactions/genericSaveInteraction`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-service-api-key": JA_SERVICE_KEY,
        },
        body: JSON.stringify(payload),
      }
    );
    if (!res.ok) console.error("JA interaction failed:", res.status, await res.text());
    return res.ok ? res.json() : null;
  } catch (err) {
    console.error("JA interaction error:", err.message);
    return null;
  }
}

module.exports = { logInteraction };