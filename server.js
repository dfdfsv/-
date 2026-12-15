const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const session = require('express-session');

const app = express();
const PORT = 3000;
const LIBRARY_FILE = path.join(__dirname, 'data', 'library.json');
const USERS_FILE = path.join(__dirname, 'data', 'users.json');

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

app.use(
  session({
    secret: process.env.SESSION_SECRET || 'ddc-library-secret-key-change-in-prod',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      maxAge: 1000 * 60 * 60 * 24 // 1 วัน
    }
  })
);

const DDC_MAIN_CLASSES = {
  0: '000 - เบ็ดเตล็ด / ความรู้ทั่วไป / คอมพิวเตอร์',
  1: '100 - ปรัชญาและจิตวิทยา',
  2: '200 - ศาสนา',
  3: '300 - สังคมศาสตร์',
  4: '400 - ภาษา',
  5: '500 - วิทยาศาสตร์และคณิตศาสตร์',
  6: '600 - เทคโนโลยีและวิทยาศาสตร์ประยุกต์',
  7: '700 - ศิลปะและนันทนาการ',
  8: '800 - วรรณกรรม',
  9: '900 - ประวัติศาสตร์และภูมิศาสตร์'
};

function readJson(filePath, fallback) {
  if (!fs.existsSync(filePath)) {
    fs.writeFileSync(filePath, JSON.stringify(fallback, null, 2), 'utf8');
    return fallback;
  }
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function writeJson(filePath, data) {
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
}

// ฟังก์ชันแฮชและตรวจสอบรหัสผ่านด้วย scrypt
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derivedKey = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derivedKey}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  const keyBuffer = Buffer.from(keyHex, 'hex');
  const derivedBuffer = crypto.scryptSync(password, salt, 64);
  if (keyBuffer.length !== derivedBuffer.length) return false;
  return crypto.timingSafeEqual(keyBuffer, derivedBuffer);
}

// เตรียมบัญชีเริ่มต้นหากยังไม่มี passwordHash
function ensureInitialAdmin() {
  const usersData = readJson(USERS_FILE, { users: [] });
  const admin = usersData.users.find(u => u.email === 'admin@library.local');
  if (admin && !admin.passwordHash) {
    admin.passwordHash = hashPassword('admin1234');
    writeJson(USERS_FILE, usersData);
  }
}
ensureInitialAdmin();

// Middleware ตรวจสอบการเข้าสู่ระบบ
function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ message: 'กรุณาเข้าสู่ระบบก่อนทำรายการ' });
  }
  next();
}

function normalizeDdcCode(rawCode) {
  if (!rawCode) return null;
  const cleaned = String(rawCode).trim();
  if (!/^\d{3}(\.\d+)?$/.test(cleaned)) {
    return null;
  }
  return cleaned;
}

function getDdcCategory(ddcCode) {
  const firstDigit = Number(ddcCode[0]);
  return DDC_MAIN_CLASSES[firstDigit] || 'ไม่ระบุหมวด';
}

// --- Auth Routes ---

// สมัครสมาชิกใหม่
app.post('/api/auth/register', (req, res) => {
  const { name, email, password } = req.body;
  const cleanName = String(name || '').trim();
  const cleanEmail = String(email || '').trim().toLowerCase();
  const rawPassword = String(password || '');

  if (!cleanName || !cleanEmail || !rawPassword) {
    return res.status(400).json({ message: 'กรุณากรอกชื่อ อีเมล และรหัสผ่านให้ครบถ้วน' });
  }
  if (!cleanEmail.includes('@')) {
    return res.status(400).json({ message: 'รูปแบบอีเมลไม่ถูกต้อง' });
  }
  if (rawPassword.length < 6) {
    return res.status(400).json({ message: 'รหัสผ่านต้องมีอย่างน้อย 6 ตัวอักษร' });
  }

  const usersData = readJson(USERS_FILE, { users: [] });
  const exists = usersData.users.some(u => u.email === cleanEmail);
  if (exists) {
    return res.status(409).json({ message: 'อีเมลนี้ถูกใช้งานแล้ว' });
  }

  const nextId =
    usersData.users.length > 0
      ? Math.max(...usersData.users.map(u => u.id)) + 1
      : 1;

  const newUser = {
    id: nextId,
    name: cleanName,
    email: cleanEmail,
    role: 'member',
    passwordHash: hashPassword(rawPassword)
  };

  usersData.users.push(newUser);
  writeJson(USERS_FILE, usersData);

  req.session.userId = newUser.id;
  req.session.userName = newUser.name;
  req.session.userRole = newUser.role;

  res.status(201).json({
    id: newUser.id,
    name: newUser.name,
    email: newUser.email,
    role: newUser.role
  });
});

// เข้าสู่ระบบ
app.post('/api/auth/login', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  if (!email || !password) {
    return res.status(400).json({ message: 'กรุณากรอกอีเมลและรหัสผ่าน' });
  }

  const usersData = readJson(USERS_FILE, { users: [] });
  const user = usersData.users.find(u => u.email === email);

  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ message: 'อีเมลหรือรหัสผ่านไม่ถูกต้อง' });
  }

  req.session.userId = user.id;
  req.session.userName = user.name;
  req.session.userRole = user.role;

  res.json({
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role
  });
});

// ออกจากระบบ
app.post('/api/auth/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('connect.sid');
    res.json({ message: 'ออกจากระบบเรียบร้อยแล้ว' });
  });
});

// ตรวจสอบข้อมูลผู้ใช้ปัจจุบัน
app.get('/api/auth/me', (req, res) => {
  if (!req.session || !req.session.userId) {
    return res.json({ user: null });
  }
  const usersData = readJson(USERS_FILE, { users: [] });
  const user = usersData.users.find(u => u.id === req.session.userId);
  if (!user) {
    return res.json({ user: null });
  }
  res.json({
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role
    }
  });
});

// --- Library & DDC Routes ---

// ดูรายการหนังสือและประวัติ (ดูได้ทั่วไป แต่การทำรายการต้องล็อกอิน)
app.get('/api/library', (req, res) => {
  const data = readJson(LIBRARY_FILE, { books: [], history: [] });
  const { ddc, q } = req.query;

  let filteredBooks = data.books;

  if (ddc && ddc !== 'ALL') {
    filteredBooks = filteredBooks.filter(b => String(b.ddcCode || '').startsWith(ddc[0]));
  }

  if (q && q.trim()) {
    const keyword = q.trim().toLowerCase();
    filteredBooks = filteredBooks.filter(
      b =>
        b.title.toLowerCase().includes(keyword) ||
        b.author.toLowerCase().includes(keyword) ||
        String(b.ddcCode || '').toLowerCase().includes(keyword)
    );
  }

  res.json({
    books: filteredBooks,
    history: data.history,
    ddcClasses: DDC_MAIN_CLASSES
  });
});

// เพิ่มหนังสือใหม่ (ต้องเข้าสู่ระบบ)
app.post('/api/books', requireAuth, (req, res) => {
  const { title, author, ddcCode } = req.body;
  const normalizedCode = normalizeDdcCode(ddcCode);

  if (!title || !title.trim() || !author || !author.trim()) {
    return res.status(400).json({ message: 'กรุณากรอกชื่อหนังสือและผู้แต่ง' });
  }
  if (!normalizedCode) {
    return res.status(400).json({
      message: 'เลขหมู่ DDC ไม่ถูกต้อง กรุณากรอกตัวเลข 3 หลัก เช่น 005 หรือ 658.4'
    });
  }

  const data = readJson(LIBRARY_FILE, { books: [], history: [] });
  const nextId = data.books.length > 0 ? Math.max(...data.books.map(b => b.id)) + 1 : 1;

  const newBook = {
    id: nextId,
    title: title.trim(),
    author: author.trim(),
    ddcCode: normalizedCode,
    ddcCategory: getDdcCategory(normalizedCode),
    available: true,
    borrower: null,
    borrowerId: null,
    borrowedAt: null
  };

  data.books.push(newBook);
  writeJson(LIBRARY_FILE, data);
  res.status(201).json(newBook);
});

// ยืมหนังสือ (ต้องเข้าสู่ระบบ)
app.post('/api/books/:id/borrow', requireAuth, (req, res) => {
  const bookId = Number(req.params.id);
  const data = readJson(LIBRARY_FILE, { books: [], history: [] });
  const book = data.books.find(b => b.id === bookId);

  if (!book) {
    return res.status(404).json({ message: 'ไม่พบหนังสือเล่มนี้' });
  }
  if (!book.available) {
    return res.status(400).json({ message: 'หนังสือเล่มนี้ถูกยืมไปแล้ว' });
  }

  const now = new Date().toISOString();
  const borrowerName = req.session.userName;

  book.available = false;
  book.borrower = borrowerName;
  book.borrowerId = req.session.userId;
  book.borrowedAt = now;

  data.history.unshift({
    id: Date.now(),
    bookId: book.id,
    title: book.title,
    ddcCode: book.ddcCode,
    borrower: borrowerName,
    action: 'ยืม',
    timestamp: now
  });

  writeJson(LIBRARY_FILE, data);
  res.json(book);
});

// คืนหนังสือ (ต้องเข้าสู่ระบบ)
app.post('/api/books/:id/return', requireAuth, (req, res) => {
  const bookId = Number(req.params.id);
  const data = readJson(LIBRARY_FILE, { books: [], history: [] });
  const book = data.books.find(b => b.id === bookId);

  if (!book) {
    return res.status(404).json({ message: 'ไม่พบหนังสือเล่มนี้' });
  }
  if (book.available) {
    return res.status(400).json({ message: 'หนังสือเล่มนี้อยู่ในระบบแล้ว ไม่ได้ถูกยืม' });
  }

  const isOwner = book.borrowerId === req.session.userId;
  const isLibrarian = req.session.userRole === 'librarian';
  if (!isOwner && !isLibrarian) {
    return res.status(403).json({ message: 'คืนหนังสือได้เฉพาะผู้ยืมเล่มนี้หรือบรรณารักษ์เท่านั้น' });
  }

  const now = new Date().toISOString();
  const previousBorrower = book.borrower;

  book.available = true;
  book.borrower = null;
  book.borrowerId = null;
  book.borrowedAt = null;

  data.history.unshift({
    id: Date.now(),
    bookId: book.id,
    title: book.title,
    ddcCode: book.ddcCode,
    borrower: previousBorrower,
    actionBy: req.session.userName,
    action: 'คืน',
    timestamp: now
  });

  writeJson(LIBRARY_FILE, data);
  res.json(book);
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});