require('dotenv').config();

const dns = require('node:dns');
const dnsServers = (process.env.DNS_SERVERS || '').split(',').map((server) => server.trim()).filter(Boolean);
if (dnsServers.length) dns.setServers(dnsServers);

const express = require('express'), cors = require('cors'), bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken'), mongoose = require('mongoose');
const fs = require('fs'), path = require('path'), { randomUUID } = require('crypto');
const app = express();
app.use(cors(), express.json({ limit: '1mb' }));

const SECRET = process.env.JWT_SECRET || 'change-me';
const ADMIN_KEY = process.env.ADMIN_KEY || 'admin-change-me';
const MIGRATE_JSON = process.env.MIGRATE_JSON === 'true';
const FILE = path.join(__dirname, 'data.json');

const movieSchema = new mongoose.Schema({
  _id: { type: mongoose.Schema.Types.Mixed, required: true },
  title: { type: String, required: true, trim: true },
  year: { type: Number, default: 0 },
  genre: { type: [String], default: [] },
  mins: { type: Number, default: 0 },
  colors: { type: [String], default: ['#333333', '#777777'] },
  desc: { type: String, default: '' },
  image: { type: String, default: '' },
  trailer: { type: String, default: '' },
  src: { type: String, required: true },
  hot: { type: Boolean, default: false },
  rights: { type: String, default: '' },
  source: { type: String, default: '' },
}, { versionKey: false });

const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  legacyId: { type: String, unique: true, sparse: true },
  hash: { type: String, required: true },
  list: { type: [String], default: [] },
  progress: { type: mongoose.Schema.Types.Mixed, default: () => ({}) },
}, { timestamps: true });

const Movie = mongoose.model('Movie', movieSchema);
const User = mongoose.model('User', userSchema);

const asyncHandler = (handler) => (req, res, next) =>
  Promise.resolve(handler(req, res, next)).catch(next);
const sign = (user) => jwt.sign({ id: String(user._id) }, SECRET, { expiresIn: '30d' });
const movieDto = (movie) => {
  const { _id, ...fields } = movie.toObject ? movie.toObject() : movie;
  return { ...fields, id: String(_id) };
};
const movieKey = (id) => /^[\da-f]{24}$/i.test(id)
  ? new mongoose.Types.ObjectId(id)
  : String(id);
const escapeRegex = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function auth(req, res, next) {
  let payload;
  try {
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    payload = jwt.verify(token, SECRET);
  } catch {
    return res.status(401).json({ error: 'Please log in' });
  }
  const userLookup = mongoose.isValidObjectId(String(payload.id))
    ? User.findById(payload.id)
    : User.findOne({ legacyId: String(payload.id) });
  userLookup.then((user) => {
    if (!user) return res.status(401).json({ error: 'Please log in' });
    req.user = user;
    next();
  }).catch(next);
}

const admin = (req, res, next) =>
  req.headers['x-admin-key'] === ADMIN_KEY ? next() : res.status(403).json({ error: 'Admin only' });

app.get('/health', (_req, res) => res.json({
  ok: mongoose.connection.readyState === 1,
  service: 'cinestream-api',
  database: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
}));

// ---- Auth ----
app.post('/auth/register', asyncHandler(async (req, res) => {
  const { email, password } = req.body || {};
  const normalizedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail) || typeof password !== 'string' || password.length < 6)
    return res.status(400).json({ error: 'Valid email and 6+ char password required' });
  const user = await User.create({
    email: normalizedEmail,
    hash: await bcrypt.hash(password, 10),
    list: [],
    progress: {},
  });
  res.status(201).json({ token: sign(user) });
}));

app.post('/auth/login', asyncHandler(async (req, res) => {
  const { email, password } = req.body || {};
  const normalizedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const user = await User.findOne({ email: normalizedEmail });
  if (!user || !(await bcrypt.compare(typeof password === 'string' ? password : '', user.hash)))
    return res.status(401).json({ error: 'Wrong email or password' });
  res.json({ token: sign(user) });
}));

// ---- Movies ----
app.get('/movies', auth, asyncHandler(async (req, res) => {
  const query = String(req.query.q || '');
  const genre = req.query.genre;
  const filter = {};
  if (query) filter.title = { $regex: escapeRegex(query), $options: 'i' };
  if (genre && genre !== 'All') filter.genre = genre;
  const movies = await Movie.find(filter).lean();
  res.json(movies.map(movieDto));
}));

app.post('/movies', admin, asyncHandler(async (req, res) => {
  const body = req.body || {};
  if (typeof body.title !== 'string' || !body.title.trim() || typeof body.src !== 'string' || !body.src.trim())
    return res.status(400).json({ error: 'title and src are required' });
  if (body.year !== undefined && !Number.isFinite(Number(body.year))) return res.status(400).json({ error: 'year must be a number' });
  if (body.mins !== undefined && !Number.isFinite(Number(body.mins))) return res.status(400).json({ error: 'mins must be a number' });
  const movie = await Movie.create({
    _id: randomUUID(),
    title: body.title.trim(),
    src: body.src.trim(),
    year: Number(body.year) || 0,
    mins: Number(body.mins) || 0,
    genre: Array.isArray(body.genre) ? body.genre.map(String) : [],
    colors: Array.isArray(body.colors) && body.colors.length >= 2 ? body.colors.map(String) : ['#333333', '#777777'],
    desc: typeof body.desc === 'string' ? body.desc : '',
    image: typeof body.image === 'string' ? body.image.trim() : '',
    trailer: typeof body.trailer === 'string' ? body.trailer.trim() : '',
    hot: body.hot === true,
    rights: typeof body.rights === 'string' ? body.rights.trim() : '',
    source: typeof body.source === 'string' ? body.source.trim() : '',
  });
  res.status(201).json(movieDto(movie));
}));

app.delete('/movies/:id', admin, asyncHandler(async (req, res) => {
  if (!req.params.id) return res.status(400).json({ error: 'Invalid movie id' });
  await Movie.deleteOne({ _id: movieKey(req.params.id) });
  res.json({ ok: true });
}));

// ---- My List & watch progress ----
app.get('/me', auth, (req, res) => res.json({ list: req.user.list, progress: req.user.progress }));

app.post('/list/:id', auth, asyncHandler(async (req, res) => {
  const id = req.params.id;
  if (!await Movie.exists({ _id: movieKey(id) })) return res.status(404).json({ error: 'Movie not found' });
  const currentList = req.user.list || [];
  req.user.list = currentList.includes(id)
    ? currentList.filter((item) => item !== id)
    : [...currentList, id];
  await req.user.save();
  res.json({ list: req.user.list });
}));

app.put('/progress/:id', auth, asyncHandler(async (req, res) => {
  const id = req.params.id;
  if (!await Movie.exists({ _id: movieKey(id) })) return res.status(404).json({ error: 'Movie not found' });
  const progress = req.user.progress || {};
  progress[id] = {
    t: Math.max(0, Number(req.body?.t) || 0),
    d: Math.max(0, Number(req.body?.d) || 0),
  };
  req.user.progress = progress;
  req.user.markModified('progress');
  await req.user.save();
  res.json({ ok: true });
}));

app.use((_req, res) => res.status(404).json({ error: 'Endpoint not found' }));
app.use((error, _req, res, _next) => {
  if (error?.code === 11000) return res.status(409).json({ error: 'Email already registered' });
  console.error(error);
  res.status(500).json({ error: 'Internal server error' });
});

function readLegacyData() {
  try {
    return fs.existsSync(FILE) ? JSON.parse(fs.readFileSync(FILE, 'utf8')) : null;
  } catch (error) {
    console.warn('Could not read data.json for migration:', error.message);
    return null;
  }
}

async function seedPublicDomainMovies() {
  const publicDomainMovies = [
    {
      _id: 'pd-nosferatu-1922',
      title: 'Nosferatu',
      year: 1922,
      genre: ['Horror', 'Silent'],
      mins: 94,
      colors: ['#171717', '#b0a78a'],
      desc: 'A vampire count moves into a German town, spreading fear and darkness.',
      image: 'https://archive.org/download/nosferatu_1922/__ia_thumb.jpg',
      src: 'https://archive.org/download/nosferatu_1922/nosferatu_1922.mp4',
      trailer: '',
      hot: true,
      rights: '1922 silent film • Original-version status should be reviewed for Nigeria',
      source: 'https://archive.org/details/nosferatu_1922',
    },
    {
      _id: 'pd-cabinet-of-dr-caligari-1920',
      title: 'The Cabinet of Dr. Caligari',
      year: 1920,
      genre: ['Horror', 'Mystery', 'Silent'],
      mins: 75,
      colors: ['#151515', '#7d7664'],
      desc: 'A hypnotist and a somnambulist become entangled in a series of mysterious murders.',
      image: 'https://archive.org/download/silent-the-cabinet-of-dr-caligari/__ia_thumb.jpg',
      src: 'https://archive.org/download/silent-the-cabinet-of-dr-caligari/The%20Cabinet%20of%20Dr.%20Caligari.mp4',
      trailer: '',
      hot: true,
      rights: '1920 silent film • Original-version status should be reviewed for Nigeria',
      source: 'https://archive.org/details/silent-the-cabinet-of-dr-caligari',
    },
  ];

  await Promise.all(publicDomainMovies.map((movie) =>
    Movie.updateOne(
      { _id: movie._id },
      { $set: movie },
      { upsert: true },
    )
  ));
}

async function initializeDatabase() {
  const mongoUri = process.env.MONGO_URI;
  if (!mongoUri) throw new Error('MONGO_URI is required. Set it in the hosting provider environment.');
  await mongoose.connect(mongoUri, {
    serverSelectionTimeoutMS: 20000,
  });

  await seedPublicDomainMovies();

  if (!MIGRATE_JSON) return;

  const legacy = readLegacyData();
  if (await Movie.countDocuments() === 0 && Array.isArray(legacy?.movies) && legacy.movies.length) {
    await Movie.insertMany(legacy.movies.map((movie) => ({
      ...movie,
      _id: movie._id ?? movie.id ?? randomUUID(),
    })));
    console.log(`Migrated ${legacy.movies.length} movies from data.json into MongoDB.`);
  }
  if (await User.countDocuments() === 0 && Array.isArray(legacy?.users) && legacy.users.length) {
    const users = legacy.users.filter((user) => user.email && user.hash).map((user) => ({
      email: user.email,
      legacyId: user.id === undefined ? undefined : String(user.id),
      hash: user.hash,
      list: (user.list || []).map(String),
      progress: user.progress || {},
    }));
    if (users.length) {
      await User.insertMany(users, { ordered: false });
      console.log(`Migrated ${users.length} users from data.json into MongoDB.`);
    }
  }
}

async function start() {
  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`CineStream API listening on port ${port}`);
  });

  try {
    await initializeDatabase();
    console.log('CineStream API connected to MongoDB.');
  } catch (error) {
    console.error('Could not connect to MongoDB:', error.message);
  }
}

start().catch((error) => {
  console.error('Could not start CineStream API:', error.message);
  process.exit(1);
});
