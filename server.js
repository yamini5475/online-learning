// Import necessary Node.js packages that we installed with npm
const express = require('express');
const mysql = require('mysql2');
const cors = require('cors');
const bcrypt = require('bcryptjs');
require('dotenv').config(); // This loads the variables from our .env file

// Initialize the Express application
const app = express();
const PORT = process.env.PORT || 5000;

// --- Middleware ---
app.use(cors());
app.use(express.json());


// --- Database Connection ---
const db = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    port: process.env.DB_PORT,
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
}).promise();


// --- API ROUTES ---

// Endpoint for user registration
app.post('/api/register', async (req, res) => {
    const { name, email, pass, c_pass, role } = req.body;

    if (!name || !email || !pass || !c_pass || !role) {
        return res.status(400).json({ error: "All required fields must be filled." });
    }
    if (pass !== c_pass) {
        return res.status(400).json({ error: "Passwords do not match." });
    }

    try {
        const hashedPassword = await bcrypt.hash(pass, 10);
        const sqlQuery = `INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?);`;
        await db.query(sqlQuery, [name, email, hashedPassword, role]);
        res.status(201).json({ message: "User registered successfully!" });
    } catch (error) {
        if (error.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({ error: "An account with this email already exists." });
        }
        console.error("Error during registration:", error);
        res.status(500).json({ error: "Failed to register user due to a server error." });
    }
});

// Endpoint for user login
app.post('/api/login', async (req, res) => {
    const { email, pass } = req.body;

    if (!email || !pass) {
        return res.status(400).json({ error: "Email and password are required." });
    }

    try {
        const sqlQuery = `SELECT * FROM users WHERE email = ?;`;
        const [users] = await db.query(sqlQuery, [email]);

        if (users.length === 0) {
            return res.status(404).json({ error: "No user found with this email." });
        }

        const user = users[0];
        const isPasswordCorrect = await bcrypt.compare(pass, user.password);

        if (!isPasswordCorrect) {
            return res.status(401).json({ error: "Invalid password." });
        }

        // In a real app, you would generate a JWT token here.
        // For now, we'll send back a success message and the user's data.
        res.status(200).json({ message: "Login successful!", user: { id: user.id, name: user.name, email: user.email, role: user.role } });

    } catch (error) {
        console.error("Error during login:", error);
        res.status(500).json({ error: "Server error during login." });
    }
});


// Endpoint to get all courses
app.get('/api/courses', async (req, res) => {
    try {
        // SQL JOIN to get the course details along with the tutor's name
        const sqlQuery = `
            SELECT 
                courses.id, 
                courses.title, 
                courses.description, 
                courses.video_count, 
                courses.thumbnail_url,
                users.name AS tutor_name 
            FROM courses 
            JOIN users ON courses.tutor_id = users.id 
            WHERE users.role = 'tutor';
        `;
        const [courses] = await db.query(sqlQuery);
        res.status(200).json(courses);
    } catch (error) {
        console.error("Error fetching courses:", error);
        res.status(500).json({ error: "Failed to fetch courses." });
    }
});

// Endpoint to get all teachers
app.get('/api/teachers', async (req, res) => {
    try {
        const sqlQuery = `SELECT id, name, profile_image_url FROM users WHERE role = 'tutor';`;
        const [teachers] = await db.query(sqlQuery);
        res.status(200).json(teachers);
    } catch (error) {
        console.error("Error fetching teachers:", error);
        res.status(500).json({ error: "Failed to fetch teachers." });
    }
});


// --- Start the Server ---
app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`);
    db.getConnection()
        .then(connection => {
            console.log('Successfully connected to the MySQL database.');
            connection.release();
        })
        .catch(err => {
            console.error('!!! DATABASE CONNECTION FAILED !!!', err.message);
        });
});
