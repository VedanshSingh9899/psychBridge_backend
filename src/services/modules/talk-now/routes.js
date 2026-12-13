const express = require("express");
const svc = require("./service");
const router = express.Router();

const sendErr = (res, e) => res
  .status(e.status || 500)
  .json({ code: e.code || "ERR", message: e.message, retry_after_sec: e.retry_after_sec });

// POST /api/v1/talk-now/join
router.post("/join", async (req, res) => {
  try {
    res.json(await svc.join(req.body || {}));
  } catch (e) {
    sendErr(res, e);
  }
});

// GET /api/v1/talk-now/status?case_id=
router.get("/status", async (req, res) => {
  try {
    res.json(await svc.status(req.query.case_id));
  } catch (e) {
    res.status(e.status || 500).json({ code: "ERR", message: e.message });
  }
});

// POST /api/v1/talk-now/triage
router.post("/triage", async (req, res) => {
  try {
    res.json(await svc.triage(req.body || {}));
  } catch (e) {
    res.status(e.status || 500).json({ code: "ERR", message: e.message });
  }
});

module.exports = router;
