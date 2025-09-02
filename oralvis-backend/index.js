const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const sqlite3 = require('sqlite3').verbose();
const multer = require('multer');
const cloudinary = require('cloudinary').v2;
const { open } = require('sqlite');

const app = express();
app.use(cors());
app.use(express.json());

// SQLite Database Setup
async function initDb() {
    const db = await open({
        filename: './oralvis.db',
        driver: sqlite3.Database
    });

    await db.exec(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE,
            password TEXT,
            role TEXT CHECK(role IN ('Technician', 'Dentist'))
        );

        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patientName TEXT,
            patientId TEXT,
            scanType TEXT,
            region TEXT,
            imageUrl TEXT,
            uploadDate DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    `);

    return db;
}

// Cloudinary Configuration
cloudinary.config({
    cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
    api_key: process.env.CLOUDINARY_API_KEY,
    api_secret: process.env.CLOUDINARY_API_SECRET
});

// Multer Setup for File Uploads
const storage = multer.memoryStorage();
const upload = multer({ storage });

// Middleware to Verify JWT
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) return res.status(401).json({ error: 'Access denied' });

    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid token' });
        req.user = user;
        next();
    });
}

// Initialize Database
let db;
(async () => {
    db = await initDb();
})();

// Login Endpoint
app.post('/login', async (req, res) => {
    const { email, password } = req.body;
    
    try {
        const user = await db.get('SELECT * FROM users WHERE email = ?', [email]);
        
        if (!user || !await bcrypt.compare(password, user.password)) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET, {
            expiresIn: '1h'
        });
        
        res.json({ token, role: user.role });
    } catch (error) {
        res.status(500).json({ error: 'Server error' });
    }
});

// Upload Endpoint (Technician Only)
app.post('/upload', authenticateToken, upload.single('image'), async (req, res) => {
    if (req.user.role !== 'Technician') {
        return res.status(403).json({ error: 'Access denied' });
    }

    const { patientName, patientId, scanType, region } = req.body;

    try {
        const result = await cloudinary.uploader.upload_stream({ resource_type: 'image' }, async (error, result) => {
            if (error) return res.status(500).json({ error: 'Upload failed' });

            await db.run(
                'INSERT INTO scans (patientName, patientId, scanType, region, imageUrl) VALUES (?, ?, ?, ?, ?)',
                [patientName, patientId, scanType, region, result.secure_url]
            );

            res.json({ message: 'Scan uploaded successfully', imageUrl: result.secure_url });
        }).end(req.file.buffer);
    } catch (error) {
        res.status(500).json({ error: 'Server error' });
    }
});

// Scans Endpoint (Dentist Only)
app.get('/scans', authenticateToken, async (req, res) => {
    if (req.user.role !== 'Dentist') {
        return res.status(403).json({ error: 'Access denied' });
    }

    try {
        const scans = await db.all('SELECT * FROM scans');
        res.json(scans);
    } catch (error) {
        res.status(500).json({ error: 'Server error' });
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));