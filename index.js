// index.js
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;

// Middleware
app.use(cors());
app.use(express.json());

// In-memory database (temporary)
let users = [];

// Generate JWT Token
const generateToken = (userId, email, name) => {
  return jwt.sign(
    { userId, email, name },
    process.env.JWT_SECRET || 'annonest-secret-key',
    { expiresIn: '7d' }
  );
};

// Simple validation function
const validateSignup = (req, res, next) => {
  const { email, password, name } = req.body;
  
  if (!email || !password || !name) {
    return res.status(400).json({
      success: false,
      message: 'All fields are required: email, password, name'
    });
  }
  
  // Email format check
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email)) {
    return res.status(400).json({
      success: false,
      message: 'Please provide a valid email address'
    });
  }
  
  // Password length check
  if (password.length < 6) {
    return res.status(400).json({
      success: false,
      message: 'Password must be at least 6 characters long'
    });
  }
  
  next();
};

// SIGNUP ENDPOINT
app.post('/api/auth/signup', validateSignup, async (req, res) => {
  try {
    const { email, password, name } = req.body;
    
    // Check if user already exists
    const existingUser = users.find(user => user.email === email);
    if (existingUser) {
      return res.status(400).json({
        success: false,
        message: 'User already exists with this email'
      });
    }
    
    // Hash the password
    const hashedPassword = await bcrypt.hash(password, 10);
    
    // Create new user
    const newUser = {
      id: Date.now().toString(),
      email,
      password: hashedPassword,
      name,
      role: 'annotator',
      createdAt: new Date().toISOString()
    };
    
    // Save user (in-memory)
    users.push(newUser);
    
    // Generate JWT token
    const token = generateToken(newUser.id, newUser.email, newUser.name);
    
    // Prepare response (remove password)
    const userResponse = {
      id: newUser.id,
      email: newUser.email,
      name: newUser.name,
      role: newUser.role,
      createdAt: newUser.createdAt
    };
    
    res.status(201).json({
      success: true,
      message: 'User registered successfully!',
      data: {
        user: userResponse,
        token: token
      }
    });
    
    console.log(`New user registered: ${email}`);
    
  } catch (error) {
    console.error('Signup error:', error);
    res.status(500).json({
      success: false,
      message: 'Internal server error',
      error: error.message
    });
  }
});

// GET ALL USERS (For testing only - remove in production)
app.get('/api/users', (req, res) => {
  const usersWithoutPasswords = users.map(user => ({
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    createdAt: user.createdAt
  }));
  
  res.json({
    success: true,
    count: users.length,
    users: usersWithoutPasswords
  });
});

// Health check endpoint
app.get('/', (req, res) => {
  res.json({
    message: ' Annonest Signup API is running!',
    endpoints: {
      signup: 'POST /api/auth/signup',
      users: 'GET /api/users (for testing)'
    }
  });
});

// Start server
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  console.log(`http://localhost:${PORT}`);
  console.log(`Signup endpoint: POST http://localhost:${PORT}/api/auth/signup`);
  console.log(`Test endpoint: GET http://localhost:${PORT}/api/users`);
});