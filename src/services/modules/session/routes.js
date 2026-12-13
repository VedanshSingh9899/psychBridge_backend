const express = require("express");
const svc = require("./service");
const router = express.Router();

// Listener presence heartbeat (Phase 1, no auth yet — Phase 2 adds OTP JWT)
router.post("/availability", async (req, res) => {
  res.json(await svc.heartbeat(req.body?.listener_id || "listener-1"));
});

// POST /api/v1/talk-now/accept  (kept under talk-now path for spec compat, handled here)
router.post("/talk-now/accept", async (req, res) => {
  try {
    res.json(await svc.accept(req.body || {}));
  } catch (e) {
    res.status(e.status || 500).json({ code: "ERR", message: e.message });
  }
});

router.get("/session/:id/messages", async (req, res) => {
  res.json({ session_id: req.params.id, messages: await svc.getMessages(req.params.id) });
});

router.post("/session/:id/messages", async (req, res) => {
  try {
    res.json(await svc.sendMessage(req.params.id, req.body || {}));
  } catch (e) {
    res.status(e.status || 500).json({ code: "ERR", message: e.message });
  }
});

router.post("/sessions/:id/end", async (req, res) => {
  try {
    res.json(await svc.endSession(req.params.id, req.body || {}));
  } catch (e) {
    res.status(e.status || 500).json({ code: "ERR", message: e.message });
  }
});

module.exports = router;
