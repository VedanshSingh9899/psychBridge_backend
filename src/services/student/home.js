const express = require("express");
const db = require("../../db/postgress");

const router = express.Router();
router.use(express.json());

async function getSchedule(institute_id, student_id) {
  const result = await db.query(
    `SELECT
      t.timetable_id,
      t.day_of_week,
      t.start_time,
      t.end_time,
      t.room,
      s.subject_code,
      tr.teacher_id,
      tr.name AS teacher_name
    FROM timetable t
    LEFT JOIN subjects s ON s.subject_id = t.subject_id
    LEFT JOIN teachers tr ON tr.teacher_id = t.teacher_id
    WHERE t.inst_id = $1
      AND t.program_id = (
        SELECT st.program_id
        FROM students st
        WHERE st.inst_id = $1 AND st.student_id = $2
        LIMIT 1
      )
    ORDER BY t.day_of_week, t.start_time`,
    [institute_id, student_id]
  );
  return result.rows;
}

async function getAttendance(institute_id, student_id) {
  const result = await db.query(
    `SELECT attendance_date, status
     FROM attendance
     WHERE inst_id = $1 AND student_id = $2
     ORDER BY attendance_date DESC`,
    [institute_id, student_id]
  );
  return result.rows;
}

async function getUpcomingDeadlines(institute_id, student_id) {
  const result = await db.query(
    `SELECT
      se.event_id,
      COALESCE(se.event_name, e.event_name, se.metadata->>'event_name') AS event_name,
      COALESCE(se.event_description, e.description, se.metadata->>'event_description') AS event_description,
      se.due_date AS event_due,
      se.start_date AS event_start,
      se.end_date AS event_end,
      se.status
    FROM student_events se
    LEFT JOIN events e ON e.event_id = se.event_id
    WHERE se.inst_id = $1
      AND se.student_id = $2
      AND se.due_date >= CURRENT_DATE
    ORDER BY se.due_date ASC`,
    [institute_id, student_id]
  );
  return result.rows;
}

async function getRecentActivity(institute_id, student_id) {
  const result = await db.query(
    `SELECT activity_type, description, activity_date, metadata
     FROM activity_logs
     WHERE inst_id = $1 AND student_id = $2
     ORDER BY activity_date DESC
     LIMIT 20`,
    [institute_id, student_id]
  );
  return result.rows;
}

async function getWhatsNew(institute_id) {
  const result = await db.query(
    `SELECT event_id, event_name, description, event_type, start_time, end_time, location
     FROM events
     WHERE inst_id = $1
     ORDER BY start_time DESC NULLS LAST
     LIMIT 20`,
    [institute_id]
  );
  return result.rows;
}

router.get("/getAttendance/:institute_id/:student_id", async (req, res) => {
  try {
    const { institute_id, student_id } = req.params;
    const attendance = await getAttendance(institute_id, student_id);
    res.json(attendance);
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.get("/getUpcomingDeadlines/:institute_id/:student_id", async (req, res) => {
  try {
    const { institute_id, student_id } = req.params;
    const deadlines = await getUpcomingDeadlines(institute_id, student_id);
    res.json(deadlines);
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.get("/getRecentActivity/:institute_id/:student_id", async (req, res) => {
  try {
    const { institute_id, student_id } = req.params;
    const activity = await getRecentActivity(institute_id, student_id);
    res.json(activity);
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.get("/getWhatsNew/:institute_id/:student_id", async (req, res) => {
  try {
    const { institute_id } = req.params;
    const whatsNew = await getWhatsNew(institute_id);
    res.json(whatsNew);
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.get("/getSchedule/:institute_id/:student_id", async (req, res) => {
  try {
    const { institute_id, student_id } = req.params;
    const schedule = await getSchedule(institute_id, student_id);
    res.json(schedule);
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

module.exports = router;
