
require("dotenv").config();

const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const pool = require("./database");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

// ==========================================
// 1. MIDDLEWARE
// ==========================================

app.use(express.json());
app.use(express.static(path.join(__dirname, "../frontend")));

// ==========================================
// 2. JWT AUTHENTICATION
// ==========================================

function authenticateToken(req, res, next) {

    const authHeader = req.headers["authorization"];
    const token = authHeader && authHeader.split(" ")[1];

    if (!token) {
        return res.status(401).json({
            message: "Access denied. Please login first."
        });
    }

    jwt.verify(token, process.env.JWT_SECRET, (error, user) => {

        if (error) {
            return res.status(403).json({
                message: "Invalid or expired token."
            });
        }

        req.user = user;
        next();
    });
}

// ==========================================
// 3. HOME ROUTE
// ==========================================

app.get("/", (req, res) => {
    res.send("ResumeForge backend is running!");
});

// ==========================================
// 4. TEST MYSQL CONNECTION
// ==========================================

app.get("/db-test", async (req, res) => {
    try {
        const [rows] = await pool.query("SELECT 1 AS result");

        res.json({
            message: "MySQL connection successful!",
            result: rows[0].result
        });

    } catch (error) {
        console.error("Database error:", error.message);

        res.status(500).json({
            message: "MySQL connection failed."
        });
    }
});

// ==========================================
// 5. USER REGISTRATION
// ==========================================

app.post("/register", async (req, res) => {
    try {
        const { name, email, password } = req.body;

        if (!name || !email || !password) {
            return res.status(400).json({
                message: "Name, email, and password are required."
            });
        }

        if (
            typeof name !== "string" ||
            typeof email !== "string" ||
            typeof password !== "string"
        ) {
            return res.status(400).json({
                message: "All fields must be valid text."
            });
        }

        const cleanName = name.trim();
        const cleanEmail = email.trim().toLowerCase();

        if (
            !cleanName ||
            cleanName.length > 100 ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)
        ) {
            return res.status(400).json({
                message: "Please enter a valid name and email."
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                message: "Password must be at least 8 characters."
            });
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        const [result] = await pool.execute(
            "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
            [cleanName, cleanEmail, hashedPassword]
        );

        res.status(201).json({
            message: "Registration successful!",
            user: {
                id: result.insertId,
                name: cleanName,
                email: cleanEmail
            }
        });

    } catch (error) {

        if (error.code === "ER_DUP_ENTRY") {
            return res.status(409).json({
                message: "This email is already registered."
            });
        }

        console.error("Registration error:", error.message);

        res.status(500).json({
            message: "Registration failed. Please try again."
        });
    }
});

// ==========================================
// 6. USER LOGIN
// ==========================================

app.post("/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        if (
            typeof email !== "string" ||
            typeof password !== "string" ||
            !email.trim() ||
            !password
        ) {
            return res.status(400).json({
                message: "Email and password are required."
            });
        }

        const [rows] = await pool.execute(
            "SELECT id, name, email, password FROM users WHERE email = ?",
            [email.trim().toLowerCase()]
        );

        if (rows.length === 0) {
            return res.status(401).json({
                message: "Invalid email or password."
            });
        }

        const user = rows[0];

        const passwordMatch = await bcrypt.compare(
            password,
            user.password
        );

        if (!passwordMatch) {
            return res.status(401).json({
                message: "Invalid email or password."
            });
        }

        const token = jwt.sign(
            { id: user.id },
            process.env.JWT_SECRET,
            { expiresIn: "1d" }
        );

        res.status(200).json({
            message: "Login successful!",
            token: token,
            user: {
                id: user.id,
                name: user.name,
                email: user.email
            }
        });

    } catch (error) {
        console.error("Login error:", error.message);

        res.status(500).json({
            message: "Login failed. Please try again."
        });
    }
});

// ==========================================
// 7. MY ACCOUNT - GET USER DETAILS
// ==========================================

app.get("/account", authenticateToken, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            "SELECT id, name, email, created_at FROM users WHERE id = ?",
            [req.user.id]
        );

        if (rows.length === 0) {
            return res.status(404).json({
                message: "User account not found."
            });
        }

        res.json({
            message: "Account details fetched successfully.",
            user: rows[0]
        });

    } catch (error) {
        console.error("Account fetch error:", error.message);

        res.status(500).json({
            message: "Could not fetch account details."
        });
    }
});

// ==========================================
// 8. MY ACCOUNT - UPDATE PROFILE
// ==========================================

app.put("/account/profile", authenticateToken, async (req, res) => {
    try {
        const { name, email } = req.body;

        if (
            typeof name !== "string" ||
            typeof email !== "string"
        ) {
            return res.status(400).json({
                message: "Name and email are required."
            });
        }

        const cleanName = name.trim();
        const cleanEmail = email.trim().toLowerCase();

        if (!cleanName || cleanName.length > 100) {
            return res.status(400).json({
                message: "Please enter a valid name."
            });
        }

        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
            return res.status(400).json({
                message: "Please enter a valid email."
            });
        }

        await pool.execute(
            "UPDATE users SET name = ?, email = ? WHERE id = ?",
            [cleanName, cleanEmail, req.user.id]
        );

        res.json({
            message: "Profile updated successfully!",
            user: {
                id: req.user.id,
                name: cleanName,
                email: cleanEmail
            }
        });

    } catch (error) {

        if (error.code === "ER_DUP_ENTRY") {
            return res.status(409).json({
                message: "This email is already registered."
            });
        }

        console.error("Profile update error:", error.message);

        res.status(500).json({
            message: "Could not update profile."
        });
    }
});

// ==========================================
// 9. MY ACCOUNT - CHANGE PASSWORD
// ==========================================

app.put("/account/password", authenticateToken, async (req, res) => {
    try {
        const { currentPassword, newPassword } = req.body;

        if (
            typeof currentPassword !== "string" ||
            typeof newPassword !== "string" ||
            !currentPassword ||
            !newPassword
        ) {
            return res.status(400).json({
                message: "Both passwords are required."
            });
        }

        if (newPassword.length < 8) {
            return res.status(400).json({
                message: "New password must be at least 8 characters."
            });
        }

        const [rows] = await pool.execute(
            "SELECT password FROM users WHERE id = ?",
            [req.user.id]
        );

        if (rows.length === 0) {
            return res.status(404).json({
                message: "User account not found."
            });
        }

        const passwordMatch = await bcrypt.compare(
            currentPassword,
            rows[0].password
        );

        if (!passwordMatch) {
            return res.status(401).json({
                message: "Current password is incorrect."
            });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 12);

        await pool.execute(
            "UPDATE users SET password = ? WHERE id = ?",
            [hashedPassword, req.user.id]
        );

        res.json({
            message: "Password changed successfully!"
        });

    } catch (error) {
        console.error("Password update error:", error.message);

        res.status(500).json({
            message: "Could not change password."
        });
    }
});

// ==========================================
// 10. SAVE RESUME
// ==========================================

app.post("/save-resume", authenticateToken, async (req, res) => {
    try {
        const { title, resumeData } = req.body;

        if (
            !resumeData ||
            typeof resumeData !== "object" ||
            Array.isArray(resumeData)
        ) {
            return res.status(400).json({
                message: "Valid resume data is required."
            });
        }

        const resumeTitle =
            typeof title === "string" && title.trim()
                ? title.trim()
                : "My Resume";

        const [result] = await pool.execute(
            "INSERT INTO resumes (user_id, title, resume_data) VALUES (?, ?, ?)",
            [
                req.user.id,
                resumeTitle,
                JSON.stringify(resumeData)
            ]
        );

        res.status(201).json({
            message: "Resume saved successfully!",
            resumeId: result.insertId
        });

    } catch (error) {
        console.error("Save resume error:", error.message);

        res.status(500).json({
            message: "Could not save resume."
        });
    }
});

// ==========================================
// 11. START SERVER
// ==========================================

app.listen(PORT, () => {
    console.log(
        "ResumeForge server running at http://localhost:" + PORT
    );
});
