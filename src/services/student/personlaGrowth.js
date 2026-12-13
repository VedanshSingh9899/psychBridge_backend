const express = require("express");
const db = require("../../db/postgress");

const router = express.Router();
router.use(express.json());

async function getSummary(inst_id, student_id) {
  const [attendance, activities, completedGoals, weekly] = await Promise.all([
    db.query(
      `SELECT
        COUNT(*)::int AS total_days,
        COUNT(*) FILTER (WHERE status = 'present')::int AS present_days
       FROM attendance
       WHERE inst_id = $1 AND student_id = $2`,
      [inst_id, student_id]
    ),
    db.query(
      `SELECT COUNT(*)::int AS total_activities
       FROM activity_logs
       WHERE inst_id = $1 AND student_id = $2`,
      [inst_id, student_id]
    ),
    db.query(
      `SELECT COUNT(*)::int AS completed_goals
       FROM student_events
       WHERE inst_id = $1 AND student_id = $2 AND status = 'completed'`,
      [inst_id, student_id]
    ),
    db.query(
      `SELECT
        DATE(activity_date) AS day,
        COUNT(*)::int AS count
       FROM activity_logs
       WHERE inst_id = $1
         AND student_id = $2
         AND activity_date >= CURRENT_DATE - INTERVAL '6 days'
       GROUP BY DATE(activity_date)
       ORDER BY day`,
      [inst_id, student_id]
    ),
  ]);

  const totalDays = attendance.rows[0]?.total_days || 0;
  const presentDays = attendance.rows[0]?.present_days || 0;
  const attendanceRate = totalDays > 0 ? (presentDays / totalDays) * 100 : 0;
  const totalActivities = activities.rows[0]?.total_activities || 0;
  const completed = completedGoals.rows[0]?.completed_goals || 0;

  return {
    xp: totalActivities * 10 + completed * 25,
    streak: Math.round(attendanceRate / 10),
    achievements: completed,
    badges: Math.floor(completed / 5),
    assignmentsCompleted: completed,
    weeklyActivity: weekly.rows,
  };
}

router.get("/", async (req, res) => {
  try {
    const inst_id = req.query.inst_id || req.body?.inst_id;
    const student_id = req.query.student_id || req.body?.student_id;

    if (!inst_id || !student_id) {
      return res
        .status(400)
        .json({ success: false, message: "inst_id and student_id are required" });
    }

    const data = await getSummary(inst_id, student_id);
    return res.json({ success: true, data });
  } catch (err) {
    return res.status(500).json({ success: false, message: err.message });
  }
});

module.exports = router;
