const express = require('express');
const bodyParser = require('body-parser');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const cors = require('cors');
const mysql = require('mysql');
const bcrypt = require('bcrypt');

const app = express();
app.use(bodyParser.json());
app.use(cors());

// MySQL Database setup
const db = mysql.createPool({
  host: 'localhost',
  user: 'root',
  password: '1234',
  database: 'wallet'
});

db.getConnection((err, connection) => {
  if (err) {
    console.error('Error connecting to MySQL database:', err);
    return;
  }
  console.log('Connected to the MySQL database.');
  connection.release();
});

// Create users table if it doesn't exist
const createTableQuery = `
CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  firstName VARCHAR(255) NOT NULL,
  lastName VARCHAR(255) NOT NULL,
  email VARCHAR(255) NOT NULL UNIQUE,
  phone VARCHAR(255) NOT NULL,
  password VARCHAR(255) NOT NULL
)
`;

db.query(createTableQuery, (err, result) => {
  if (err) {
    console.error('Error creating users table:', err);
  } else {
    console.log('Users table created or already exists.');
  }
});


// In-memory storage for OTPs
const otpStore = {};

// Generate and send OTP
app.post('/send-otp', (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).send('Email is required');

  const otp = crypto.randomInt(100000, 999999).toString();
  otpStore[email] = { otp: otp, timestamp: Date.now() };

  const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
      user: 'muralisai2004@gmail.com', // Replace with your email
      pass: 'vggc wjtq arxd jins'     // Replace with app password
    }
  });

  const mailOptions = {
    from: 'muralisai2004@gmail.com',
    to: email,
    subject: 'Your Wallet Verification OTP',
    text: `Your OTP for wallet creation is: ${otp}`
  };

  transporter.sendMail(mailOptions, (error, info) => {
    if (error) {
      console.error('Error sending email:', error);
      return res.status(500).send('Failed to send OTP');
    }
    console.log('OTP sent:', info.response);
    res.send({ status: 'OTP sent' });
  });
});

// Verify OTP and Create Account
app.post('/verify-otp', async (req, res) => {
  console.log("Received request to /verify-otp");
  console.log("Request body:", req.body);

  const { email, otp, firstName, lastName, phone, password } = req.body;
  if (!email || !otp || !firstName || !lastName || !phone || !password) {
    console.log("Validation failed: All fields are required");
    return res.status(400).send('All fields are required');
  }

  const storedOtp = otpStore[email];
  if (!storedOtp || storedOtp.otp !== otp) {
    console.log("Validation failed: Invalid OTP");
    return res.status(401).send({ verified: false, message: 'Invalid OTP' });
  }

  // Check if OTP is expired (e.g., 10 minutes)
  if (Date.now() - storedOtp.timestamp > 10 * 60 * 1000) {
    console.log("Validation failed: OTP expired");
    delete otpStore[email];
    return res.status(401).send({ verified: false, message: 'OTP expired' });
  }

  try {
    const hashedPassword = await bcrypt.hash(password, 10);

    const sql = `INSERT INTO users (firstName, lastName, email, phone, password) VALUES (?, ?, ?, ?, ?)`;
    db.query(sql, [firstName, lastName, email, phone, hashedPassword], function(err, result) {
      if (err) {
        console.error("Database insertion error:", err.message);
        return res.status(500).send('Error creating account');
      }
      console.log(`A row has been inserted with id ${result.insertId}`);
      delete otpStore[email];
      res.send({ verified: true });
    });
  } catch (error) {
    console.error("Error in /verify-otp endpoint:", error);
    res.status(500).send('Error creating account');
  }
});

// Login
app.post('/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).send('Email and password are required');
  }

  const sql = `SELECT * FROM users WHERE email = ?`;
  db.query(sql, [email], async (err, results) => {
    if (err) {
      console.error(err.message);
      return res.status(500).send('Server error');
    }
    if (results.length === 0) {
      return res.status(404).send('User not found');
    }

    const user = results[0];
    const match = await bcrypt.compare(password, user.password);
    if (match) {
      res.send({ 
        success: true, 
        message: 'Login successful'
      });
    } else {
      res.status(401).send('Invalid credentials');
    }
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
