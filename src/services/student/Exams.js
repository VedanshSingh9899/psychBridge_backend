const express = require("express");
const db = require("../../db/postgress");

const router = express.Router();
router.use(express.json());

async function getExamResult(inst_id, student_id) {
  const result = await db.query(
    `SELECT
      sr.result_id,
      sr.student_id,
      sr.session_id,
      sr.class,
      sr.result_status,
      s.session_name,
      s.starting_date
    FROM student_results sr
    LEFT JOIN academic_session s ON s.session_id = sr.session_id
    WHERE sr.student_id = $1
      AND EXISTS (
        SELECT 1
        FROM students st
        WHERE st.student_id = sr.student_id
          AND st.inst_id = $2
      )
    ORDER BY s.starting_date DESC NULLS LAST`,
    [student_id, inst_id]
  );

  return result.rows;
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

    const data = await getExamResult(inst_id, student_id);
    return res.json({ success: true, data });
  } catch (err) {
    return res.status(500).json({ success: false, message: err.message });
  }
});

module.exports = router;
