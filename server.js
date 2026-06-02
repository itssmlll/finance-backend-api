const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./db');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

// MIDDLEWARE: VALIDASI KEAMANAN TOKEN JWT
const authMiddleware = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.status(401).json({ message: 'Akses ditolak, token tidak ada' });

    try {
        const token = authHeader.split(" ")[1];
        const verified = jwt.verify(token, process.env.JWT_SECRET);
        req.user = verified;
        next();
    } catch (err) {
        res.status(400).json({ message: 'Token tidak valid' });
    }
};

// ENDPOINT 1: REGISTER USER BARU (NATIVE AUTH UNTUK PUBLIK)
app.post('/api/auth/register', async (req, res) => {
    const { name, email, password } = req.body;
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        await db.query(
            'INSERT INTO users (name, email, password) VALUES (?, ?, ?)',
            [name, email, hashedPassword]
        );
        res.status(201).json({ success: true, message: 'User berhasil didaftarkan' });
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

// ENDPOINT 2: LOGIN USER (MENGHASILKAN TOKEN)
app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body;
    try {
        const [users] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
        if (users.length === 0) return res.status(404).json({ message: 'User tidak ditemukan' });

        const validPassword = await bcrypt.compare(password, users[0].password);
        if (!validPassword) return res.status(400).json({ message: 'Password salah' });

        const token = jwt.sign({ id: users[0].id }, process.env.JWT_SECRET, { expiresIn: '24h' });
        res.json({ success: true, token, user: { id: users[0].id, name: users[0].name } });
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

// ENDPOINT 3: AMBIL DATA ANALITIK 12 BULAN (DILINDUNGI JWT)
app.get('/api/analytics', authMiddleware, async (req, res) => {
    const userId = req.user.id;
    try {
        const queryStr = `
            SELECT 
                raw_date AS rawDate,
                short_label AS shortLabel,
                SUM(CASE WHEN type = 'pemasukan' THEN amount ELSE 0 END) AS Pemasukan,
                SUM(CASE WHEN type = 'pengeluaran' THEN amount ELSE 0 END) AS Pengeluaran
            FROM transactions
            WHERE user_id = ?
            GROUP BY raw_date, short_label
            ORDER BY raw_date ASC
        `;
        
        const [rows] = await db.query(queryStr, [userId]);
        res.json({ success: true, financeData: rows });
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server Backend berjalan final di port ${PORT}`));