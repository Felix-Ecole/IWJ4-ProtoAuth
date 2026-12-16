const express = require("express");
const authController = require("../../controllers/authController");

const router = express.Router();

router.get("/login/:provider", authController.redirectToProvider);
router.get("/callback/:provider", authController.handleProviderCallback);

module.exports = router;
