import express from ("express");
const db = require("../../db/postgress");

const router = express.Router();
router.use(express.json());

async function getStudentProfile(inst_id, student_id) {
  const result = await db.query(
    `SELECT
      student_id,
      enroll_no,
      inst_id,
      program_id,
      name,
      email,
      phone_no,
      class
    FROM students
    WHERE inst_id = $1 AND student_id = $2
    LIMIT 1`,
    [inst_id, student_id]
  );
  return result.rows[0] || null;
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

    const profile = await getStudentProfile(inst_id, student_id);
    return res.json({ success: true, data: profile });
  } catch (err) {
    return res.status(500).json({ success: false, message: err.message });
  }
});

module.exports = router;
