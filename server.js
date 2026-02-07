require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const { createClient } = require('@supabase/supabase-js');
const auth = require('./middleware/auth');

const app = express();

// Supabase client
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

// CORS
app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json());

// ─── Health check ────────────────────────────────
app.get('/', (req, res) => {
  res.json({ status: 'Activity Planner API is running!' });
});

// ─── AUTH: Register ──────────────────────────────
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;

    if (!username || !email || !password) {
      return res.status(400).json({ error: 'All fields are required' });
    }
    if (username.length < 3) {
      return res.status(400).json({ error: 'Username must be at least 3 characters' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters' });
    }

    // Check if user exists
    const { data: existingUser } = await supabase
      .from('users')
      .select('id')
      .or(`email.eq.${email.toLowerCase()},username.eq.${username}`)
      .limit(1)
      .single();

    if (existingUser) {
      return res.status(400).json({ error: 'Username or email already exists' });
    }

    // Hash password and create user
    const hashedPassword = await bcrypt.hash(password, 12);

    const { data: newUser, error: userError } = await supabase
      .from('users')
      .insert({
        username: username.trim(),
        email: email.toLowerCase().trim(),
        password: hashedPassword
      })
      .select('id, username, email')
      .single();

    if (userError) {
      console.error('User creation error:', userError);
      if (userError.code === '23505') {
        return res.status(400).json({ error: 'Username or email already exists' });
      }
      return res.status(500).json({ error: 'Failed to create user' });
    }

    // Create empty planner data
    const { error: plannerError } = await supabase
      .from('planner_data')
      .insert({ user_id: newUser.id });

    if (plannerError) {
      console.error('Planner creation error:', plannerError);
    }

    // Generate token
    const token = jwt.sign(
      { userId: newUser.id },
      process.env.JWT_SECRET,
      { expiresIn: '30d' }
    );

    res.status(201).json({
      token,
      user: { id: newUser.id, username: newUser.username, email: newUser.email }
    });

  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── AUTH: Login ─────────────────────────────────
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'All fields are required' });
    }

    // Find user by email
    const { data: user, error } = await supabase
      .from('users')
      .select('id, username, email, password')
      .eq('email', email.toLowerCase().trim())
      .single();

    if (error || !user) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }

    // Check password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }

    // Generate token
    const token = jwt.sign(
      { userId: user.id },
      process.env.JWT_SECRET,
      { expiresIn: '30d' }
    );

    res.json({
      token,
      user: { id: user.id, username: user.username, email: user.email }
    });

  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── AUTH: Get current user ──────────────────────
app.get('/api/auth/me', auth, async (req, res) => {
  try {
    const { data: user, error } = await supabase
      .from('users')
      .select('id, username, email')
      .eq('id', req.userId)
      .single();

    if (error || !user) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.json({
      user: { id: user.id, username: user.username, email: user.email }
    });

  } catch (err) {
    console.error('Get user error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── PLANNER: Get data ──────────────────────────
app.get('/api/planner', auth, async (req, res) => {
  try {
    let { data, error } = await supabase
      .from('planner_data')
      .select('*')
      .eq('user_id', req.userId)
      .single();

    // If no data exists, create it
    if (error || !data) {
      const { data: newData, error: createError } = await supabase
        .from('planner_data')
        .insert({ user_id: req.userId })
        .select('*')
        .single();

      if (createError) {
        console.error('Create planner error:', createError);
        return res.status(500).json({ error: 'Server error' });
      }
      data = newData;
    }

    res.json({
      tasks: data.tasks || {},
      longTerms: data.long_terms || [],
      goalProgress: data.goal_progress || {},
      points: data.points || 0,
      streak: data.streak || 0,
      theme: data.theme || 'dark'
    });

  } catch (err) {
    console.error('Get planner error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── PLANNER: Update data ───────────────────────
app.put('/api/planner', auth, async (req, res) => {
  try {
    const { tasks, longTerms, goalProgress, points, streak, theme } = req.body;

    const updateData = { updated_at: new Date().toISOString() };

    if (tasks !== undefined)        updateData.tasks = tasks;
    if (longTerms !== undefined)    updateData.long_terms = longTerms;
    if (goalProgress !== undefined) updateData.goal_progress = goalProgress;
    if (points !== undefined)       updateData.points = points;
    if (streak !== undefined)       updateData.streak = streak;
    if (theme !== undefined)        updateData.theme = theme;

    // Try to update existing record
    const { data: existing } = await supabase
      .from('planner_data')
      .select('id')
      .eq('user_id', req.userId)
      .single();

    if (existing) {
      const { error } = await supabase
        .from('planner_data')
        .update(updateData)
        .eq('user_id', req.userId);

      if (error) {
        console.error('Update error:', error);
        return res.status(500).json({ error: 'Failed to update' });
      }
    } else {
      // Create new record
      updateData.user_id = req.userId;
      const { error } = await supabase
        .from('planner_data')
        .insert(updateData);

      if (error) {
        console.error('Insert error:', error);
        return res.status(500).json({ error: 'Failed to save' });
      }
    }

    res.json({ success: true });

  } catch (err) {
    console.error('Update planner error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── PLANNER: Reset all data ────────────────────
app.delete('/api/planner', auth, async (req, res) => {
  try {
    const { error } = await supabase
      .from('planner_data')
      .update({
        tasks: {},
        long_terms: [],
        goal_progress: {},
        points: 0,
        streak: 0,
        updated_at: new Date().toISOString()
      })
      .eq('user_id', req.userId);

    if (error) {
      console.error('Delete error:', error);
      return res.status(500).json({ error: 'Failed to reset' });
    }

    res.json({ success: true });

  } catch (err) {
    console.error('Delete planner error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── Start Server ───────────────────────────────
const PORT = process.env.PORT || 3000;

// Test Supabase connection then start
async function start() {
  try {
    const { data, error } = await supabase
      .from('users')
      .select('id')
      .limit(1);

    if (error) {
      console.error('Supabase connection test failed:', error.message);
      console.error('Check your SUPABASE_URL and SUPABASE_SERVICE_KEY');
      process.exit(1);
    }

    console.log('✅ Connected to Supabase');

    app.listen(PORT, '0.0.0.0', () => {
      console.log(`✅ Server running on port ${PORT}`);
    });

  } catch (err) {
    console.error('Startup error:', err);
    process.exit(1);
  }
}

start();