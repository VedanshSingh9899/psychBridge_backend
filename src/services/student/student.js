import {express} from 'express';

const profile = require("./profile");
const home = require("./home");
const personalGoal = require("./personalGoal");
const personalgrowth = require("./personlaGrowth");
const exam = require("./Exams");
const router = express.Router();

router.use(`/profile`, profile);
router.use(`/home`, home);
router.use(`/personal-goals`, personalGoal);
router.use(`/personal-growth`, personalgrowth);
router.use(`/exam`, exam);

export const student = router;