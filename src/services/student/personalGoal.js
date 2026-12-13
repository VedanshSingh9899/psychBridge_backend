const express = require("express");
const db = require("../../db/postgress");

const router = express.Router();
router.use(express.json());

async function addGoal(data) {
  let {
    inst_id,
    student_id,
    event_id,
    event_name = null,
    event_description = null,
    event_due = null,
    event_start = null,
    event_end = null,
    status = "active",
  } = data;

  if (!inst_id || !student_id || !event_id) {
    return {
      success: false,
      message: "inst_id, student_id and event_id are required",
    };
  }

  let metadata = {
    event_name,
    event_description,
  };

  let result = await db.query(
    `INSERT INTO student_events
      (inst_id, student_id, event_id, event_name, event_description, due_date, start_date, end_date, status, metadata)
     VALUES ($1, $2, $3, $4, $5, $6, COALESCE($7, CURRENT_TIMESTAMP), $8, $9, $10::jsonb)
     ON CONFLICT (inst_id, student_id, event_id)
     DO UPDATE SET
       event_name = EXCLUDED.event_name,
       event_description = EXCLUDED.event_description,
       due_date = EXCLUDED.due_date,
       start_date = EXCLUDED.start_date,
       end_date = EXCLUDED.end_date,
       status = EXCLUDED.status,
       metadata = EXCLUDED.metadata
     RETURNING inst_id, student_id, event_id, event_name, event_description, due_date, start_date, end_date, status, metadata`,
    [
      inst_id,
      student_id,
      event_id,
      event_name,
      event_description,
      event_due,
      event_start,
      event_end,
      status,
      JSON.stringify(metadata),
    ]
  );

  return {
    success: true,
    message: "Personal goal saved in PostgreSQL",
    data: result.rows[0],
  };
}

async function getGoals(filters) {
  const { inst_id, student_id, status } = filters;
  const where = [];
  const values = [];

  if (inst_id) {
    values.push(inst_id);
    where.push(`se.inst_id = $${values.length}`);
  }
  if (student_id) {
    values.push(student_id);
    where.push(`se.student_id = $${values.length}`);
  }
  if (status) {
    values.push(status);
    where.push(`se.status = $${values.length}`);
  }

  const whereClause = where.length ? `WHERE ${where.join(" AND ")}` : "";
  const result = await db.query(
    `SELECT
      se.inst_id,
      se.student_id,
      se.event_id,
      COALESCE(se.event_name, e.event_name, se.metadata->>'event_name') AS event_name,
      COALESCE(se.event_description, e.description, se.metadata->>'event_description') AS event_description,
      se.due_date AS event_due,
      se.start_date AS event_start,
      se.end_date AS event_end,
      se.status
    FROM student_events se
    LEFT JOIN events e ON e.event_id = se.event_id
    ${whereClause}
    ORDER BY se.start_date DESC`,
    values
  );
  return result.rows;
}

async function updateGoal(data) {
  const { inst_id, student_id, event_id, status = "completed" } = data;
  if (!inst_id || !student_id || !event_id) {
    return {
      success: false,
      message: "inst_id, student_id and event_id are required",
    };
  }

  const result = await db.query(
    `UPDATE student_events
     SET status = $4,
         end_date = CASE WHEN $4 = 'completed' THEN CURRENT_TIMESTAMP ELSE end_date END
     WHERE inst_id = $1 AND student_id = $2 AND event_id = $3
     RETURNING inst_id, student_id, event_id, due_date, start_date, end_date, status, metadata`,
    [inst_id, student_id, event_id, status]
  );

  return {
    success: true,
    message: "Personal goal updated in PostgreSQL",
    data: result.rows[0] || null,
  };
}

async function deleteGoal(data) {
  const { inst_id, student_id, event_id } = data;
  if (!inst_id || !student_id || !event_id) {
    return {
      success: false,
      message: "inst_id, student_id and event_id are required",
    };
  }

  const result = await db.query(
    `DELETE FROM student_events
     WHERE inst_id = $1 AND student_id = $2 AND event_id = $3
     RETURNING inst_id, student_id, event_id`,
    [inst_id, student_id, event_id]
  );
  return {
    success: true,
    message: "Personal goal deleted from PostgreSQL",
    data: result.rows[0] || null,
  };
}

router.post("/", async (req, res) => {
  try {
    const result = await addGoal(req.body || {});
    res.json(result);
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.get("/", async (req, res) => {
  try {
    const goals = await getGoals(req.query || {});
    res.json({ success: true, data: goals });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.put("/", async (req, res) => {
  try {
    const result = await updateGoal(req.body || {});
    res.json(result);
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.delete("/", async (req, res) => {
  try {
    const payload = Object.keys(req.body || {}).length ? req.body : req.query;
    const result = await deleteGoal(payload || {});
    res.json(result);
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

module.exports = router;
