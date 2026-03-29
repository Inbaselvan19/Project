// ============================================================
//  SmartIssueTracker — server.js
//  Combines DB initialization + Express API into one file.
//  Run with:  node server.js
// ============================================================

const express  = require('express');
const mysql    = require('mysql2/promise');
const cors     = require('cors');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
require('dotenv').config({ path: 'smart.env' });

// ── Config ──────────────────────────────────────────────────
const DB_CONFIG = {
    host:     process.env.DB_HOST     || 'localhost',
    user:     process.env.DB_USER     || 'root',
    password: process.env.DB_PASSWORD || 'your_password',
    database: process.env.DB_NAME     || 'smartconnect_db'
};
const JWT_SECRET  = process.env.JWT_SECRET || 'super_secret_key';
const PORT        = process.env.PORT       || 3000;
const generateId  = (prefix) => prefix + Date.now() + Math.floor(Math.random() * 1000);

// ── Step 1: Initialise tables (DB must already exist) ───────
async function initDB(pool) {
    console.log('🔧 Ensuring all tables exist...');

    await pool.query(`
        CREATE TABLE IF NOT EXISTS citizens (
            id            VARCHAR(50)  PRIMARY KEY,
            name          VARCHAR(100) NOT NULL,
            email         VARCHAR(100) UNIQUE NOT NULL,
            mobile        VARCHAR(20)  NOT NULL,
            address       TEXT,
            password_hash VARCHAR(255) NOT NULL,
            created_at    TIMESTAMP    DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await pool.query(`
        CREATE TABLE IF NOT EXISTS officials (
            id            VARCHAR(50)  PRIMARY KEY,
            name          VARCHAR(100) NOT NULL,
            username      VARCHAR(100) UNIQUE NOT NULL,
            department    VARCHAR(50)  NOT NULL,
            department_id VARCHAR(50)  UNIQUE NOT NULL,
            mobile        VARCHAR(20)  NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            created_at    TIMESTAMP    DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await pool.query(`
        CREATE TABLE IF NOT EXISTS problems (
            id            VARCHAR(50)  PRIMARY KEY,
            citizen_id    VARCHAR(50)  NOT NULL,
            department    VARCHAR(50)  NOT NULL,
            priority      VARCHAR(20)  NOT NULL,
            description   TEXT         NOT NULL,
            location      VARCHAR(255) NOT NULL,
            status        VARCHAR(20)  DEFAULT 'pending',
            assigned_to   VARCHAR(50)  NULL,
            image_data    LONGTEXT     NULL,
            proof_image   LONGTEXT     NULL,
            feedback      TEXT         NULL,
            date_reported TIMESTAMP    DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (citizen_id) REFERENCES citizens(id)
        )
    `);

    console.log('✅ Database ready.');
}

// ── Step 2: Boot Express after DB is ready ───────────────────
async function startServer() {
    const db  = mysql.createPool(DB_CONFIG);
    await initDB(db);   // create tables using the pool

    const app = express();
    app.use(cors());
    app.use(express.json({ limit: '50mb' }));
    app.use(express.static('public'));

    // ── Auth middleware ──────────────────────────────────────
    const authenticateToken = (req, res, next) => {
        const token = (req.headers['authorization'] || '').split(' ')[1];
        if (!token) return res.sendStatus(401);
        jwt.verify(token, JWT_SECRET, (err, user) => {
            if (err) return res.sendStatus(403);
            req.user = user;
            next();
        });
    };

    // ── AUTH ENDPOINTS ───────────────────────────────────────

    app.post('/api/auth/register', async (req, res) => {
        const { type, name, mobile, address, email, password, department, departmentId, username } = req.body;
        try {
            const hash = await bcrypt.hash(password, 10);
            if (type === 'citizen') {
                const id = generateId('cit');
                await db.query(
                    'INSERT INTO citizens (id, name, email, mobile, address, password_hash) VALUES (?, ?, ?, ?, ?, ?)',
                    [id, name, email, mobile, address, hash]
                );
                res.status(201).json({ message: 'Citizen registered successfully' });
            } else if (type === 'official') {
                const id = generateId('off');
                await db.query(
                    'INSERT INTO officials (id, name, username, department, department_id, mobile, password_hash) VALUES (?, ?, ?, ?, ?, ?, ?)',
                    [id, name, username, department, departmentId, mobile, hash]
                );
                res.status(201).json({ message: 'Official registered successfully' });
            } else {
                res.status(400).json({ error: 'Invalid user type' });
            }
        } catch (err) {
            console.error('Register error:', err.message);
            res.status(500).json({ error: 'Registration failed. User might already exist.' });
        }
    });

    app.post('/api/auth/login', async (req, res) => {
        const { type, username, password } = req.body;
        if (type === 'admin') {
            if (username === 'admin' && password === 'admin123') {
                const token = jwt.sign({ id: 'admin', type: 'admin' }, JWT_SECRET, { expiresIn: '1d' });
                return res.json({ token, user: { id: 'admin', name: 'Super Admin', type: 'admin' } });
            }
            return res.status(401).json({ error: 'Invalid admin credentials' });
        }
        try {
            let userRow = null;
            if (type === 'citizen') {
                const [rows] = await db.query('SELECT * FROM citizens WHERE email = ?', [username]);
                userRow = rows[0];
            } else if (type === 'official') {
                const [rows] = await db.query('SELECT * FROM officials WHERE department_id = ?', [username]);
                userRow = rows[0];
            }
            if (userRow && await bcrypt.compare(password, userRow.password_hash)) {
                const user = { ...userRow };
                delete user.password_hash;
                user.type = type;
                const token = jwt.sign({ id: user.id, type }, JWT_SECRET, { expiresIn: '7d' });
                return res.json({ token, user });
            }
            res.status(401).json({ error: 'Invalid credentials' });
        } catch (err) {
            console.error('Login error:', err.message);
            res.status(500).json({ error: 'Server error' });
        }
    });

    // ── USER MANAGEMENT (ADMIN) ──────────────────────────────

    app.get('/api/users', authenticateToken, async (req, res) => {
        if (req.user.type !== 'admin') return res.status(403).json({ error: 'Forbidden' });
        try {
            const [citizens]  = await db.query('SELECT id, name, email, mobile, address FROM citizens');
            const [officials] = await db.query('SELECT id, name, username, department, department_id, mobile FROM officials');
            res.json({ citizens, officials });
        } catch (err) {
            console.error('GET /api/users error:', err.message);
            res.status(500).json({ error: err.message });
        }
    });

    app.delete('/api/users/:type/:id', authenticateToken, async (req, res) => {
        if (req.user.type !== 'admin') return res.status(403).json({ error: 'Forbidden' });
        try {
            const table = req.params.type === 'citizen' ? 'citizens' : 'officials';
            await db.query(`DELETE FROM ${table} WHERE id = ?`, [req.params.id]);
            res.json({ message: 'User deleted' });
        } catch (err) {
            res.status(500).json({ error: 'Database error' });
        }
    });

    // ── PROBLEM / TICKET ENDPOINTS ───────────────────────────

    app.post('/api/problems', authenticateToken, async (req, res) => {
        const { id, department, priority, description, location, imageData } = req.body;
        try {
            await db.query(
                `INSERT INTO problems (id, citizen_id, department, priority, description, location, image_data)
                 VALUES (?, ?, ?, ?, ?, ?, ?)`,
                [id, req.user.id, department, priority, description, location, imageData]
            );
            res.status(201).json({ message: 'Ticket created successfully' });
        } catch (err) {
            console.error('POST /api/problems error:', err.message);
            res.status(500).json({ error: 'Database error' });
        }
    });

    app.get('/api/problems', authenticateToken, async (req, res) => {
        try {
            const [rows] = await db.query('SELECT * FROM problems ORDER BY date_reported DESC');
            res.json(rows);
        } catch (err) {
            res.status(500).json({ error: 'Database error' });
        }
    });

    app.put('/api/problems/:id/status', authenticateToken, async (req, res) => {
        const { status, proofImage } = req.body;
        try {
            await db.query(
                'UPDATE problems SET status = ?, assigned_to = ?, proof_image = ? WHERE id = ?',
                [status, req.user.id, proofImage, req.params.id]
            );
            res.json({ message: 'Status updated' });
        } catch (err) {
            res.status(500).json({ error: 'Database error' });
        }
    });

    app.put('/api/problems/:id/feedback', authenticateToken, async (req, res) => {
        const { feedback } = req.body;
        try {
            await db.query('UPDATE problems SET feedback = ? WHERE id = ?', [feedback, req.params.id]);
            res.json({ message: 'Feedback submitted' });
        } catch (err) {
            res.status(500).json({ error: 'Database error' });
        }
    });

    app.put('/api/problems/:id/admin-action', authenticateToken, async (req, res) => {
        if (req.user.type !== 'admin') return res.status(403).json({ error: 'Forbidden' });
        const { status, feedbackAppend, clearProof } = req.body;
        try {
            let query  = `UPDATE problems SET status = ?, feedback = CONCAT(IFNULL(feedback, ''), ?)`;
            let params = [status, feedbackAppend];
            if (clearProof) query += `, proof_image = NULL`;
            query += ` WHERE id = ?`;
            params.push(req.params.id);
            await db.query(query, params);
            res.json({ message: 'Admin action applied' });
        } catch (err) {
            res.status(500).json({ error: 'Database error' });
        }
    });

    // ── Start listening ──────────────────────────────────────
    app.listen(PORT, () => console.log(`🚀 Server running on http://localhost:${PORT}`));
}

// ── Kick off ─────────────────────────────────────────────────
startServer().catch(err => {
    console.error('❌ Failed to start server:', err.message);
    process.exit(1);
});