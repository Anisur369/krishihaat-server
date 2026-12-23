import 'dotenv/config';
import cors from 'cors';
import express from 'express';
import crypto from 'crypto';
import { MongoClient, ObjectId } from 'mongodb';
import { jwtVerify, createRemoteJWKSet } from 'jose';

const port = process.env.PORT || 5000;
const app = express();

const normalizeUrl = (value) => String(value || '').trim().replace(/\/+$/, '');
const isLocalUrl = (value) =>
  /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(normalizeUrl(value));

const configuredClientUrl = normalizeUrl(process.env.CLIENT_URL);
const configuredAuthUrl = normalizeUrl(process.env.BETTER_AUTH_URL);

// On Vercel, ignore a localhost BETTER_AUTH_URL copied from local dev config.
// CLIENT_URL (or a non-local BETTER_AUTH_URL) is the public Next.js origin.
const clientUrl =
  (configuredClientUrl && !isLocalUrl(configuredClientUrl) ? configuredClientUrl : '') ||
  (configuredAuthUrl && !isLocalUrl(configuredAuthUrl) ? configuredAuthUrl : '') ||
  configuredClientUrl ||
  configuredAuthUrl ||
  'http://localhost:3000';

const allowedOrigins = [
  ...new Set(
    [
      ...(process.env.CORS_ORIGINS ||
        'http://localhost:3000,https://krishihaat.vercel.app,https://krishihaat-woad.vercel.app')
        .split(',')
        .map((o) => o.trim())
        .filter(Boolean),
      clientUrl,
      configuredAuthUrl,
    ].filter(Boolean)
  ),
];

app.use(
  cors({
    origin(origin, cb) {
      if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
      return cb(new Error('Not allowed by CORS'));
    },
    credentials: true,
  })
);
app.use(express.json());
app.use(express.urlencoded({ extended: true })); // SSLCommerz posts form-urlencoded

const client = new MongoClient(process.env.BETTER_AUTH_DB_URL);

export async function connectToMongoDB() {
  await client.connect();
  console.log('Connected to MongoDB');
  return client;
}

const mongoClient = await connectToMongoDB();
const db = mongoClient.db(process.env.MONGODB_DB_NAME || 'krishihaatDB');

const usersCollection = db.collection('user');
const batchesCollection = db.collection('batches');
const cropsCollection = db.collection('crops');
const paymentsCollection = db.collection('payments');
const ordersCollection = db.collection('orders');

const BATCH_TRANSITIONS = {
  open: new Set(['dispatched', 'cancelled']),
  dispatched: new Set(['delivered']),
  delivered: new Set(),
  cancelled: new Set(),
};

const toObjectId = (id) => (ObjectId.isValid(id) ? new ObjectId(id) : null);

const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

// JWT verification: Better Auth JWKS (EdDSA) via BETTER_AUTH_JWKS_URL, or
// derived from the client origin + /api/auth/jwks. Optional HS256 JWT_SECRET fallback.
const authBaseUrl =
  configuredAuthUrl && !(process.env.VERCEL && isLocalUrl(configuredAuthUrl))
    ? configuredAuthUrl
    : clientUrl;
const jwksUrl =
  normalizeUrl(process.env.BETTER_AUTH_JWKS_URL) ||
  (authBaseUrl ? `${authBaseUrl}/api/auth/jwks` : '');
const jwks = jwksUrl ? createRemoteJWKSet(new URL(jwksUrl)) : null;

// Tokens are issued by the Next.js Better Auth instance. The deployed client
// and local dev (localhost:3000) share the same JWKS key pair, so accept
// issuer/audience values from the auth base, CORS origins (which include the
// deployed client and local dev) and any explicit trusted origins.
const trustedTokenOrigins = [
  ...new Set(
    [
      authBaseUrl,
      ...allowedOrigins,
      ...(process.env.BETTER_AUTH_TRUSTED_ORIGINS || '')
        .split(',')
        .map((o) => normalizeUrl(o))
        .filter(Boolean),
    ].filter(Boolean)
  ),
];

async function decodeBearerToken(token) {
  if (jwks) {
    const { payload } = await jwtVerify(token, jwks, {
      issuer: trustedTokenOrigins.length ? trustedTokenOrigins : undefined,
      audience: trustedTokenOrigins.length ? trustedTokenOrigins : undefined,
    });
    return payload;
  }
  if (process.env.JWT_SECRET) {
    const secret = new TextEncoder().encode(process.env.JWT_SECRET);
    const { payload } = await jwtVerify(token, secret);
    return payload;
  }
  throw new Error('Token verification is not configured');
}

// ---------------- Auth & Role Middlewares ----------------
const verifyToken = asyncHandler(async (req, res, next) => {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) return res.status(401).json({ message: 'Unauthorized: missing token' });

  try {
    const payload = await decodeBearerToken(token);
    const email =
      typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : '';
    if (!email) {
      return res.status(401).json({ message: 'Unauthorized: invalid token payload' });
    }
    req.user = { ...payload, email };
    next();
  } catch {
    return res.status(401).json({ message: 'Unauthorized: invalid or expired token' });
  }
});

const attachDbUser = async (email) =>
  usersCollection.findOne({ email: email.toLowerCase() });

const verifyUser = asyncHandler(async (req, res, next) => {
  const dbUser = await attachDbUser(req.user.email);
  if (!dbUser) return res.status(403).json({ message: 'Forbidden: user not found' });
  if ((dbUser.role || 'user') !== 'user') {
    return res.status(403).json({ message: 'Forbidden: users only' });
  }
  req.dbUser = dbUser;
  next();
});

const verifyOperator = asyncHandler(async (req, res, next) => {
  const dbUser = await attachDbUser(req.user.email);
  if (!dbUser) return res.status(403).json({ message: 'Forbidden: user not found' });
  if (dbUser.role !== 'operator') {
    return res.status(403).json({ message: 'Forbidden: operators only' });
  }
  req.dbUser = dbUser;
  next();
});

const requireVerifiedOperator = (req, res, next) => {
  if (!req.dbUser?.isVerified) {
    return res.status(403).json({
      message: 'Your account is waiting for admin verification. You can create batches after you are verified.',
    });
  }
  next();
};

const verifyAdmin = asyncHandler(async (req, res, next) => {
  const dbUser = await attachDbUser(req.user.email);
  if (!dbUser) return res.status(403).json({ message: 'Forbidden: user not found' });
  if (dbUser.role !== 'admin') {
    return res.status(403).json({ message: 'Forbidden: admins only' });
  }
  req.dbUser = dbUser;
  next();
});

// ---------------- Health & Public Routes ----------------
app.get('/', (req, res) => {
  res.json({ ok: true, service: 'KrishiHaat API' });
});

app.get('/api/crops', asyncHandler(async (req, res) => {
  const filter = req.query.all === 'true' ? {} : { isActive: { $ne: false } };
  const crops = await cropsCollection.find(filter).sort({ name: 1 }).toArray();
  res.json({ crops });
}));

app.get('/api/batches', asyncHandler(async (req, res) => {
  const page = Math.max(1, Number(req.query.page) || 1);
  const limit = Math.min(50, Math.max(1, Number(req.query.limit) || 9));
  const query = { status: req.query.status || 'open' };

  if (req.query.category) query.category = req.query.category;
  if (req.query.district) query.district = req.query.district;
  if (req.query.search?.trim()) {
    const rx = new RegExp(req.query.search.trim(), 'i');
    query.$or = [{ title: rx }, { cropName: rx }];
  }

  const sortMap = {
    'price-asc': { pricePerKg: 1, createdAt: -1 },
    'price-desc': { pricePerKg: -1, createdAt: -1 },
    'harvest-asc': { harvestDate: 1, createdAt: -1 },
  };
  const sortBy = sortMap[req.query.sort] || { createdAt: -1 };

  const [batches, total] = await Promise.all([
    batchesCollection
      .find(query)
      .sort(sortBy)
      .skip((page - 1) * limit)
      .limit(limit)
      .toArray(),
    batchesCollection.countDocuments(query),
  ]);

  res.json({
    batches,
    total,
    page,
    totalPages: Math.max(1, Math.ceil(total / limit)),
  });
}));

app.get('/api/batches/:id', asyncHandler(async (req, res) => {
  const oid = toObjectId(req.params.id);
  if (!oid) return res.status(400).json({ message: 'Invalid batch ID' });

  const batch = await batchesCollection.findOne({ _id: oid });
  if (!batch) return res.status(404).json({ message: 'Batch not found' });
  res.json({ batch });
}));

// ---------------- Profile (All Logged-in Roles) ----------------
app.get('/api/profile', verifyToken, asyncHandler(async (req, res) => {
  const user = await attachDbUser(req.user.email);
  if (!user) return res.status(404).json({ message: 'Profile not found' });
  res.json({ user });
}));

app.patch('/api/profile', verifyToken, asyncHandler(async (req, res) => {
  const { name, image, phone, district, address, farmName } = req.body;
  const updateFields = {};
  if (typeof name === 'string' && name.trim()) updateFields.name = name.trim();
  if (typeof image === 'string') updateFields.image = image.trim();
  if (typeof phone === 'string') updateFields.phone = phone.trim();
  if (typeof district === 'string') updateFields.district = district.trim();
  if (typeof address === 'string') updateFields.address = address.trim();
  if (typeof farmName === 'string') updateFields.farmName = farmName.trim();

  await usersCollection.updateOne(
    { email: req.user.email },
    { $set: updateFields }
  );
  const updated = await attachDbUser(req.user.email);
  res.json({ message: 'Profile updated', user: updated });
}));

// ---------------- User: Orders & Payments ----------------
function isSslcommerzConfigured() {
  return Boolean(process.env.SSLCOMMERZ_STORE_ID && process.env.SSLCOMMERZ_STORE_PASS);
}

async function createSslcommerzSession(order) {
  const serverUrl = process.env.SERVER_URL || `http://localhost:${port}`;
  const isSandbox = (process.env.SSLCOMMERZ_SANDBOX || 'true') === 'true';
  const initUrl = isSandbox
    ? 'https://sandbox.sslcommerz.com/gwprocess/v4/api.php'
    : 'https://securepay.sslcommerz.com/gwprocess/v4/api.php';

  const formBody = new URLSearchParams({
    store_id: process.env.SSLCOMMERZ_STORE_ID || '',
    store_passwd: process.env.SSLCOMMERZ_STORE_PASS || '',
    total_amount: String(order.totalAmount),
    currency: 'BDT',
    tran_id: order.tranId,
    success_url: `${serverUrl}/api/payment/success`,
    fail_url: `${serverUrl}/api/payment/fail`,
    cancel_url: `${serverUrl}/api/payment/cancel`,
    shipping_method: 'Courier',
    product_name: order.batchTitle || order.cropName || 'Harvest pre-order',
    product_category: order.category || 'Agriculture',
    product_profile: 'non-physical-goods',
    cus_name: order.buyerName,
    cus_email: order.buyerEmail,
    cus_add1: order.deliveryAddress,
    cus_city: order.deliveryDistrict,
    cus_country: 'Bangladesh',
    cus_phone: order.buyerPhone,
    ship_name: order.buyerName,
    ship_add1: order.deliveryAddress,
    ship_city: order.deliveryDistrict,
    ship_country: 'Bangladesh',
  });

  const sslRes = await fetch(initUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: formBody.toString(),
  });
  const sslData = await sslRes.json().catch(() => ({}));
  if (!sslData?.GatewayPageURL) {
    throw new Error('Failed to initiate SSLCommerz payment');
  }
  return sslData.GatewayPageURL;
}

app.post('/api/orders', verifyToken, verifyUser, asyncHandler(async (req, res) => {
  const { batchId, buyerPhone, deliveryDistrict, deliveryAddress, quantityKg } = req.body;
  const oid = toObjectId(batchId);
  if (!oid) return res.status(400).json({ message: 'Invalid batchId' });

  const qty = Number(quantityKg);
  if (!Number.isInteger(qty) || qty <= 0) {
    return res.status(400).json({ message: 'quantityKg must be a positive whole number' });
  }
  if (!buyerPhone || !deliveryDistrict || !deliveryAddress) {
    return res.status(400).json({ message: 'Phone, district, and address are required' });
  }

  const batch = await batchesCollection.findOne({ _id: oid });
  if (!batch) return res.status(404).json({ message: 'Batch not found' });
  if (batch.status !== 'open') {
    return res.status(400).json({ message: 'Batch is not open for orders' });
  }
  if (new Date(batch.harvestDate) < new Date()) {
    return res.status(400).json({ message: 'Harvest date has already passed' });
  }
  if (qty < Number(batch.minOrderKg || 1)) {
    return res.status(400).json({ message: `Minimum order is ${batch.minOrderKg} kg` });
  }
  if (qty > Number(batch.availableKg || 0)) {
    return res.status(400).json({ message: 'Not enough available kg in this batch' });
  }

  const pricePerKg = Number(batch.pricePerKg ?? batch.pricePerkg);
  const deliveryCharge = Number(batch.deliveryCharge || 0);
  const totalAmount = qty * pricePerKg + deliveryCharge;
  const tranId = `KH-${Date.now()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

  const orderDoc = {
    batchId: oid,
    batchTitle: batch.title,
    cropName: batch.cropName,
    category: batch.category || 'Agriculture',
    image: batch.image,
    harvestDate: batch.harvestDate,
    operatorEmail: batch.operatorEmail,
    farmName: batch.farmName,
    buyerName: req.dbUser.name || req.user.name || 'User',
    buyerEmail: req.user.email,
    buyerPhone: String(buyerPhone).trim(),
    deliveryDistrict: String(deliveryDistrict).trim(),
    deliveryAddress: String(deliveryAddress).trim(),
    quantityKg: qty,
    pricePerKg,
    deliveryCharge,
    totalAmount,
    status: 'pending',
    paymentStatus: 'unpaid',
    tranId,
    createdAt: new Date(),
  };

  const insertRes = await ordersCollection.insertOne(orderDoc);

  res.status(201).json({
    message: 'Order confirmed. Continue to payment.',
    orderId: insertRes.insertedId,
    tranId,
    totalAmount,
    status: orderDoc.status,
    paymentStatus: orderDoc.paymentStatus,
  });
}));

app.get('/api/orders/my', verifyToken, verifyUser, asyncHandler(async (req, res) => {
  const filter = { buyerEmail: req.user.email };
  if (req.query.status && req.query.status !== 'all') {
    filter.status = req.query.status;
  }
  const orders = await ordersCollection.find(filter).sort({ createdAt: -1 }).toArray();
  res.json({ orders });
}));

app.get('/api/orders/:id', verifyToken, verifyUser, asyncHandler(async (req, res) => {
  const oid = toObjectId(req.params.id);
  if (!oid) return res.status(400).json({ message: 'Invalid order id' });
  const order = await ordersCollection.findOne({ _id: oid, buyerEmail: req.user.email });
  if (!order) return res.status(404).json({ message: 'Order not found' });
  res.json({ order, gatewayConfigured: isSslcommerzConfigured() });
}));

app.post('/api/orders/:id/pay', verifyToken, verifyUser, asyncHandler(async (req, res) => {
  const oid = toObjectId(req.params.id);
  if (!oid) return res.status(400).json({ message: 'Invalid order id' });
  const order = await ordersCollection.findOne({ _id: oid, buyerEmail: req.user.email });
  if (!order) return res.status(404).json({ message: 'Order not found' });
  if (order.paymentStatus === 'paid') {
    return res.status(400).json({ message: 'This order is already paid' });
  }
  if (order.paymentStatus === 'refund_pending') {
    return res.status(400).json({ message: 'This order is awaiting a refund and cannot be paid again' });
  }
  if (!isSslcommerzConfigured()) {
    return res.status(503).json({
      message: 'Online payment gateway is not configured on the server.',
      code: 'gateway_not_configured',
      gatewayConfigured: false,
    });
  }

  const batch = await batchesCollection.findOne({ _id: order.batchId });
  if (!batch || batch.status !== 'open') {
    return res.status(400).json({ message: 'This batch is no longer open for orders' });
  }
  if (new Date(batch.harvestDate) < new Date()) {
    return res.status(400).json({ message: 'Harvest date has already passed' });
  }
  if (Number(batch.availableKg || 0) < Number(order.quantityKg || 0)) {
    return res.status(400).json({ message: 'Not enough available kg in this batch' });
  }

  const tranId = `KH-${Date.now()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
  const updatedOrder = await ordersCollection.findOneAndUpdate(
    { _id: order._id },
    { $set: { tranId, status: 'pending', paymentStatus: 'unpaid' } },
    { returnDocument: 'after' }
  );
  const paymentOrder = updatedOrder || { ...order, tranId };

  try {
    const gatewayUrl = await createSslcommerzSession(paymentOrder);
    res.json({ orderId: order._id, tranId, GatewayPageURL: gatewayUrl });
  } catch (err) {
    res.status(502).json({
      message: err?.message || 'Failed to initiate SSLCommerz payment',
      orderId: order._id,
      tranId,
    });
  }
}));

app.post('/api/orders/:id/demo-pay', verifyToken, verifyUser, asyncHandler(async (req, res) => {
  if (isSslcommerzConfigured()) {
    return res.status(403).json({
      message: 'Demo payment is disabled because SSLCommerz is configured on the server.',
    });
  }

  const oid = toObjectId(req.params.id);
  if (!oid) return res.status(400).json({ message: 'Invalid order id' });
  const order = await ordersCollection.findOne({ _id: oid, buyerEmail: req.user.email });
  if (!order) return res.status(404).json({ message: 'Order not found' });
  if (order.paymentStatus === 'paid') {
    return res.status(400).json({ message: 'This order is already paid' });
  }
  if (order.paymentStatus === 'refund_pending') {
    return res.status(400).json({ message: 'This order is awaiting a refund and cannot be paid again' });
  }

  const batch = await batchesCollection.findOne({ _id: order.batchId });
  if (!batch || batch.status !== 'open') {
    return res.status(400).json({ message: 'This batch is no longer open for orders' });
  }
  if (new Date(batch.harvestDate) < new Date()) {
    return res.status(400).json({ message: 'Harvest date has already passed' });
  }
  if (Number(batch.availableKg || 0) < Number(order.quantityKg || 0)) {
    return res.status(400).json({ message: 'Not enough available kg in this batch' });
  }

  const updatedBatch = await batchesCollection.findOneAndUpdate(
    {
      _id: order.batchId,
      status: 'open',
      availableKg: { $gte: order.quantityKg },
    },
    { $inc: { availableKg: -order.quantityKg } },
    { returnDocument: 'after' }
  );

  const paymentDoc = {
    orderId: order._id,
    batchId: order.batchId,
    tranId: order.tranId,
    valId: `DEMO-${order.tranId}`,
    amount: Number(order.totalAmount || 0),
    currency: 'BDT',
    status: 'VALID',
    cardType: 'Demo Payment',
    buyerEmail: order.buyerEmail,
    operatorEmail: order.operatorEmail,
    cropName: order.cropName,
    createdAt: new Date(),
  };

  if (!updatedBatch) {
    await paymentsCollection.insertOne(paymentDoc);
    await ordersCollection.updateOne(
      { _id: order._id },
      { $set: { status: 'cancelled', paymentStatus: 'refund_pending' } }
    );
    return res.json({
      orderId: order._id,
      tranId: order.tranId,
      refundPending: true,
      message: 'Stock ran out before your order could be confirmed.',
    });
  }

  await paymentsCollection.insertOne(paymentDoc);
  await ordersCollection.updateOne(
    { _id: order._id },
    { $set: { status: 'confirmed', paymentStatus: 'paid' } }
  );
  res.json({
    orderId: order._id,
    tranId: order.tranId,
    paymentStatus: 'paid',
    message: 'Demo payment successful',
  });
}));

app.get('/api/payments/my', verifyToken, verifyUser, asyncHandler(async (req, res) => {
  const payments = await paymentsCollection
    .find({ buyerEmail: req.user.email })
    .sort({ createdAt: -1 })
    .toArray();
  res.json({ payments });
}));

app.get('/api/user/stats', verifyToken, verifyUser, asyncHandler(async (req, res) => {
  const [agg] = await ordersCollection
    .aggregate([
      { $match: { buyerEmail: req.user.email } },
      {
        $group: {
          _id: null,
          totalOrders: { $sum: 1 },
          activeOrders: {
            $sum: {
              $cond: [{ $in: ['$status', ['confirmed', 'dispatched']] }, 1, 0],
            },
          },
          totalKgPurchased: {
            $sum: {
              $cond: [{ $eq: ['$paymentStatus', 'paid'] }, '$quantityKg', 0],
            },
          },
          totalSpent: {
            $sum: {
              $cond: [{ $eq: ['$paymentStatus', 'paid'] }, '$totalAmount', 0],
            },
          },
        },
      },
    ])
    .toArray();

  res.json({
    totalOrders: agg?.totalOrders || 0,
    activeOrders: agg?.activeOrders || 0,
    totalKgPurchased: agg?.totalKgPurchased || 0,
    totalSpent: agg?.totalSpent || 0,
  });
}));

// ---------------- SSLCommerz Callbacks (No Overselling) ----------------
async function validateSslPayment(valId) {
  const isSandbox = (process.env.SSLCOMMERZ_SANDBOX || 'true') === 'true';
  const base = isSandbox
    ? 'https://sandbox.sslcommerz.com'
    : 'https://securepay.sslcommerz.com';
  const url = `${base}/validator/api/validationserverAPI.php?val_id=${encodeURIComponent(
    valId
  )}&store_id=${encodeURIComponent(
    process.env.SSLCOMMERZ_STORE_ID || ''
  )}&store_passwd=${encodeURIComponent(
    process.env.SSLCOMMERZ_STORE_PASS || ''
  )}&format=json`;
  const r = await fetch(url);
  return r.json();
}

app.post('/api/payment/success', asyncHandler(async (req, res) => {
  const { tran_id, val_id, amount, card_type } = req.body;

  const order = await ordersCollection.findOne({ tranId: tran_id });
  if (!order) {
    return res.redirect(`${clientUrl}/payment/fail?reason=order_not_found`);
  }

  const validation = await validateSslPayment(val_id);
  const validAmount = Number(validation?.amount || amount || 0);
  const isValid =
    validation?.status === 'VALID' &&
    validation?.tran_id === tran_id &&
    Math.abs(validAmount - Number(order.totalAmount)) < 0.01;

  if (!isValid) {
    await ordersCollection.updateOne(
      { _id: order._id },
      { $set: { status: 'failed', paymentStatus: 'unpaid' } }
    );
    await paymentsCollection.insertOne({
      orderId: order._id,
      batchId: order.batchId,
      tranId: tran_id,
      valId: val_id || null,
      amount: validAmount,
      currency: 'BDT',
      status: 'FAILED',
      cardType: card_type || validation?.card_type || 'Unknown',
      buyerEmail: order.buyerEmail,
      operatorEmail: order.operatorEmail,
      cropName: order.cropName,
      createdAt: new Date(),
    });
    return res.redirect(`${clientUrl}/payment/fail?tranId=${encodeURIComponent(tran_id)}`);
  }

  // Record VALID payment
  await paymentsCollection.insertOne({
    orderId: order._id,
    batchId: order.batchId,
    tranId: tran_id,
    valId: val_id,
    amount: validAmount,
    currency: 'BDT',
    status: 'VALID',
    cardType: validation?.card_type || card_type || 'SSLCommerz',
    buyerEmail: order.buyerEmail,
    operatorEmail: order.operatorEmail,
    cropName: order.cropName,
    createdAt: new Date(),
  });

  // Challenge 4: atomic conditional inventory deduction
  const updatedBatch = await batchesCollection.findOneAndUpdate(
    {
      _id: order.batchId,
      status: 'open',
      availableKg: { $gte: order.quantityKg },
    },
    { $inc: { availableKg: -order.quantityKg } },
    { returnDocument: 'after' }
  );

  if (!updatedBatch) {
    await ordersCollection.updateOne(
      { _id: order._id },
      { $set: { status: 'cancelled', paymentStatus: 'refund_pending' } }
    );
    return res.redirect(
      `${clientUrl}/payment/success?tranId=${encodeURIComponent(tran_id)}&refundPending=1`
    );
  }

  await ordersCollection.updateOne(
    { _id: order._id },
    { $set: { status: 'confirmed', paymentStatus: 'paid' } }
  );

  return res.redirect(`${clientUrl}/payment/success?tranId=${encodeURIComponent(tran_id)}`);
}));

app.post('/api/payment/fail', asyncHandler(async (req, res) => {
  const { tran_id, amount, card_type } = req.body;
  const order = await ordersCollection.findOne({ tranId: tran_id });

  if (order) {
    await ordersCollection.updateOne(
      { _id: order._id },
      { $set: { status: 'failed', paymentStatus: 'unpaid' } }
    );
    await paymentsCollection.insertOne({
      orderId: order._id,
      batchId: order.batchId,
      tranId: tran_id,
      amount: Number(amount || order.totalAmount),
      currency: 'BDT',
      status: 'FAILED',
      cardType: card_type || 'Unknown',
      buyerEmail: order.buyerEmail,
      operatorEmail: order.operatorEmail,
      cropName: order.cropName,
      createdAt: new Date(),
    });
  }
  res.redirect(`${clientUrl}/payment/fail?tranId=${encodeURIComponent(tran_id || '')}`);
}));

app.post('/api/payment/cancel', asyncHandler(async (req, res) => {
  const { tran_id, amount, card_type } = req.body;
  const order = await ordersCollection.findOne({ tranId: tran_id });

  if (order) {
    await ordersCollection.updateOne(
      { _id: order._id },
      { $set: { status: 'cancelled', paymentStatus: 'unpaid' } }
    );
    await paymentsCollection.insertOne({
      orderId: order._id,
      batchId: order.batchId,
      tranId: tran_id,
      amount: Number(amount || order.totalAmount),
      currency: 'BDT',
      status: 'CANCELLED',
      cardType: card_type || 'Unknown',
      buyerEmail: order.buyerEmail,
      operatorEmail: order.operatorEmail,
      cropName: order.cropName,
      createdAt: new Date(),
    });
  }
  res.redirect(`${clientUrl}/payment/cancel?tranId=${encodeURIComponent(tran_id || '')}`);
}));

// ---------------- Operator: Batches & Stats ----------------
app.post(
  '/api/batches',
  verifyToken,
  verifyOperator,
  requireVerifiedOperator,
  asyncHandler(async (req, res) => {
    const cropId = toObjectId(req.body.cropId);
    if (!cropId) return res.status(400).json({ message: 'Valid cropId is required' });

    const crop = await cropsCollection.findOne({ _id: cropId });
    if (!crop || crop.isActive === false) {
      return res.status(400).json({ message: 'Crop must exist and be active' });
    }

    const totalKg = Number(req.body.totalKg);
    const pricePerKg = Number(req.body.pricePerKg);
    const minOrderKg = Number(req.body.minOrderKg);
    const deliveryCharge = Number(req.body.deliveryCharge);

    if ([totalKg, pricePerKg, minOrderKg, deliveryCharge].some((n) => !(n > 0))) {
      return res.status(400).json({ message: 'Numeric fields must be positive' });
    }
    if (new Date(req.body.harvestDate) <= new Date()) {
      return res.status(400).json({ message: 'Harvest date must be in the future' });
    }

    const doc = {
      cropId,
      cropName: crop.name,
      category: crop.category,
      title: String(req.body.title || '').trim(),
      description: String(req.body.description || '').trim(),
      image: String(req.body.image || crop.image || '').trim(),
      district: String(req.body.district || req.dbUser.district || '').trim(),
      harvestDate: new Date(req.body.harvestDate),
      totalKg,
      availableKg: totalKg,
      pricePerKg,
      minOrderKg,
      deliveryCharge,
      status: 'open',
      operatorName: req.dbUser.name,
      operatorEmail: req.user.email,
      farmName: req.dbUser.farmName || 'Verified Farm',
      createdAt: new Date(),
    };

    const result = await batchesCollection.insertOne(doc);
    res.status(201).json({ batch: { _id: result.insertedId, ...doc } });
  })
);

app.get('/api/operator/batches', verifyToken, verifyOperator, asyncHandler(async (req, res) => {
  const batches = await batchesCollection
    .find({ operatorEmail: req.user.email })
    .sort({ createdAt: -1 })
    .toArray();
  res.json({ batches });
}));

app.patch('/api/batches/:id', verifyToken, verifyOperator, asyncHandler(async (req, res) => {
  const oid = toObjectId(req.params.id);
  if (!oid) return res.status(400).json({ message: 'Invalid batch ID' });

  const batch = await batchesCollection.findOne({ _id: oid, operatorEmail: req.user.email });
  if (!batch) return res.status(404).json({ message: 'Batch not found' });
  if (batch.status !== 'open') {
    return res.status(400).json({ message: 'Only open batches can be edited' });
  }

  const soldKg = Number(batch.totalKg) - Number(batch.availableKg);
  const nextTotalKg = req.body.totalKg !== undefined ? Number(req.body.totalKg) : batch.totalKg;
  if (nextTotalKg < soldKg) {
    return res.status(400).json({ message: `totalKg cannot be less than already sold (${soldKg} kg)` });
  }

  const deltaKg = nextTotalKg - Number(batch.totalKg);
  const update = {
    $set: {
      title: req.body.title ?? batch.title,
      description: req.body.description ?? batch.description,
      image: req.body.image ?? batch.image,
      district: req.body.district ?? batch.district,
      harvestDate: req.body.harvestDate ? new Date(req.body.harvestDate) : batch.harvestDate,
      totalKg: nextTotalKg,
      pricePerKg: req.body.pricePerKg !== undefined ? Number(req.body.pricePerKg) : batch.pricePerKg,
      minOrderKg: req.body.minOrderKg !== undefined ? Number(req.body.minOrderKg) : batch.minOrderKg,
      deliveryCharge:
        req.body.deliveryCharge !== undefined ? Number(req.body.deliveryCharge) : batch.deliveryCharge,
    },
    $inc: { availableKg: deltaKg },
  };

  await batchesCollection.updateOne({ _id: oid }, update);
  const updated = await batchesCollection.findOne({ _id: oid });
  res.json({ batch: updated });
}));

app.patch('/api/batches/:id/status', verifyToken, verifyOperator, asyncHandler(async (req, res) => {
  const oid = toObjectId(req.params.id);
  if (!oid) return res.status(400).json({ message: 'Invalid batch ID' });

  const nextStatus = req.body.status;
  const batch = await batchesCollection.findOne({ _id: oid, operatorEmail: req.user.email });
  if (!batch) return res.status(404).json({ message: 'Batch not found' });

  const allowed = BATCH_TRANSITIONS[batch.status] || new Set();
  if (!allowed.has(nextStatus)) {
    return res.status(400).json({
      message: `Cannot transition batch from ${batch.status} to ${nextStatus}`,
    });
  }

  await batchesCollection.updateOne({ _id: oid }, { $set: { status: nextStatus } });

  if (nextStatus === 'dispatched') {
    await ordersCollection.updateMany(
      { batchId: oid, status: 'confirmed' },
      { $set: { status: 'dispatched' } }
    );
  } else if (nextStatus === 'delivered') {
    await ordersCollection.updateMany(
      { batchId: oid, status: 'dispatched' },
      { $set: { status: 'delivered' } }
    );
  } else if (nextStatus === 'cancelled') {
    await ordersCollection.updateMany(
      { batchId: oid, paymentStatus: 'paid' },
      { $set: { status: 'cancelled', paymentStatus: 'refund_pending' } }
    );
  }

  res.json({ message: `Batch status updated to ${nextStatus}`, status: nextStatus });
}));

app.delete('/api/batches/:id', verifyToken, verifyOperator, asyncHandler(async (req, res) => {
  const oid = toObjectId(req.params.id);
  if (!oid) return res.status(400).json({ message: 'Invalid batch ID' });

  const batch = await batchesCollection.findOne({ _id: oid, operatorEmail: req.user.email });
  if (!batch) return res.status(404).json({ message: 'Batch not found' });

  const confirmedCount = await ordersCollection.countDocuments({
    batchId: oid,
    paymentStatus: 'paid',
  });
  if (confirmedCount > 0) {
    return res.status(400).json({ message: 'Cannot delete batch with confirmed paid orders' });
  }

  await batchesCollection.deleteOne({ _id: oid });
  res.json({ message: 'Batch deleted' });
}));

app.get('/api/batches/:id/orders', verifyToken, verifyOperator, asyncHandler(async (req, res) => {
  const oid = toObjectId(req.params.id);
  if (!oid) return res.status(400).json({ message: 'Invalid batch ID' });

  const batch = await batchesCollection.findOne({ _id: oid, operatorEmail: req.user.email });
  if (!batch) return res.status(404).json({ message: 'Batch not found' });

  const orders = await ordersCollection.find({ batchId: oid }).sort({ createdAt: -1 }).toArray();
  const paidOrders = orders.filter((o) => o.paymentStatus === 'paid');
  const totalKgSold = paidOrders.reduce((sum, o) => sum + Number(o.quantityKg || 0), 0);
  const revenue = paidOrders.reduce((sum, o) => sum + Number(o.totalAmount || 0), 0);

  res.json({
    batch,
    orders,
    summary: {
      totalOrders: orders.length,
      totalKgSold,
      kgLeft: Number(batch.availableKg || 0),
      revenue,
    },
  });
}));

app.get('/api/operator/stats', verifyToken, verifyOperator, asyncHandler(async (req, res) => {
  const [batchStats] = await batchesCollection
    .aggregate([
      { $match: { operatorEmail: req.user.email } },
      {
        $group: {
          _id: null,
          totalBatches: { $sum: 1 },
          openBatches: { $sum: { $cond: [{ $eq: ['$status', 'open'] }, 1, 0] } },
          totalKgSold: {
            $sum: { $max: [0, { $subtract: ['$totalKg', '$availableKg'] }] },
          },
        },
      },
    ])
    .toArray();

  const [revStats] = await paymentsCollection
    .aggregate([
      { $match: { operatorEmail: req.user.email, status: 'VALID' } },
      { $group: { _id: null, totalRevenue: { $sum: '$amount' } } },
    ])
    .toArray();

  res.json({
    totalBatches: batchStats?.totalBatches || 0,
    openBatches: batchStats?.openBatches || 0,
    totalKgSold: batchStats?.totalKgSold || 0,
    totalRevenue: revStats?.totalRevenue || 0,
  });
}));

// ---------------- Admin: Crops, Users, Batches, Payments, Stats ----------------
app.post('/api/crops', verifyToken, verifyAdmin, asyncHandler(async (req, res) => {
  const doc = {
    name: String(req.body.name || '').trim(),
    category: String(req.body.category || '').trim(),
    image: String(req.body.image || '').trim(),
    season: String(req.body.season || '').trim(),
    description: String(req.body.description || '').trim(),
    isActive: req.body.isActive !== false,
    createdAt: new Date(),
  };
  if (!doc.name || !doc.category) {
    return res.status(400).json({ message: 'Crop name and category are required' });
  }
  const result = await cropsCollection.insertOne(doc);
  res.status(201).json({ crop: { _id: result.insertedId, ...doc } });
}));

app.patch('/api/crops/:id', verifyToken, verifyAdmin, asyncHandler(async (req, res) => {
  const oid = toObjectId(req.params.id);
  if (!oid) return res.status(400).json({ message: 'Invalid crop ID' });

  const allowed = {};
  for (const key of ['name', 'category', 'image', 'season', 'description', 'isActive']) {
    if (req.body[key] !== undefined) allowed[key] = req.body[key];
  }
  await cropsCollection.updateOne({ _id: oid }, { $set: allowed });
  const crop = await cropsCollection.findOne({ _id: oid });
  res.json({ crop });
}));

app.delete('/api/crops/:id', verifyToken, verifyAdmin, asyncHandler(async (req, res) => {
  const oid = toObjectId(req.params.id);
  if (!oid) return res.status(400).json({ message: 'Invalid crop ID' });

  const usedCount = await batchesCollection.countDocuments({ cropId: oid });
  if (usedCount > 0) {
    return res.status(400).json({ message: 'Crop is in use by batches; set it inactive instead' });
  }
  await cropsCollection.deleteOne({ _id: oid });
  res.json({ message: 'Crop deleted' });
}));

app.get('/api/admin/users', verifyToken, verifyAdmin, asyncHandler(async (req, res) => {
  const filter = {};
  if (req.query.role && req.query.role !== 'all') filter.role = req.query.role;
  const users = await usersCollection.find(filter).sort({ createdAt: -1 }).toArray();
  res.json({ users });
}));

app.patch('/api/admin/users/:id/verify', verifyToken, verifyAdmin, asyncHandler(async (req, res) => {
  const oid = toObjectId(req.params.id);
  if (!oid) return res.status(400).json({ message: 'Invalid user ID' });

  const isVerified = Boolean(req.body.isVerified);
  await usersCollection.updateOne({ _id: oid }, { $set: { isVerified } });
  const user = await usersCollection.findOne({ _id: oid });
  res.json({ user });
}));

app.get('/api/admin/batches', verifyToken, verifyAdmin, asyncHandler(async (req, res) => {
  const filter = {};
  if (req.query.status && req.query.status !== 'all') filter.status = req.query.status;
  const batches = await batchesCollection.find(filter).sort({ createdAt: -1 }).toArray();
  res.json({ batches });
}));

app.get('/api/admin/payments', verifyToken, verifyAdmin, asyncHandler(async (req, res) => {
  const filter = {};
  if (req.query.status && req.query.status !== 'all') filter.status = req.query.status;

  const [payments, validAgg] = await Promise.all([
    paymentsCollection.find(filter).sort({ createdAt: -1 }).toArray(),
    paymentsCollection
      .aggregate([
        { $match: { status: 'VALID' } },
        { $group: { _id: null, totalValidRevenue: { $sum: '$amount' } } },
      ])
      .toArray(),
  ]);

  res.json({
    payments,
    totalValidRevenue: validAgg[0]?.totalValidRevenue || 0,
  });
}));

app.get('/api/admin/stats', verifyToken, verifyAdmin, asyncHandler(async (req, res) => {
  const [userAgg, batchAgg, revAgg, revenueByCategory] = await Promise.all([
    usersCollection
      .aggregate([
        {
          $group: {
            _id: null,
            totalUsers: { $sum: 1 },
            totalOperators: { $sum: { $cond: [{ $eq: ['$role', 'operator'] }, 1, 0] } },
            pendingOperators: {
              $sum: {
                $cond: [
                  { $and: [{ $eq: ['$role', 'operator'] }, { $ne: ['$isVerified', true] }] },
                  1,
                  0,
                ],
              },
            },
          },
        },
      ])
      .toArray(),
    batchesCollection.aggregate([{ $count: 'totalBatches' }]).toArray(),
    paymentsCollection
      .aggregate([
        { $match: { status: 'VALID' } },
        { $group: { _id: null, totalRevenue: { $sum: '$amount' } } },
      ])
      .toArray(),
    paymentsCollection
      .aggregate([
        { $match: { status: 'VALID' } },
        { $group: { _id: '$cropName', revenue: { $sum: '$amount' } } },
        { $sort: { revenue: -1 } },
      ])
      .toArray(),
  ]);

  res.json({
    totalUsers: userAgg[0]?.totalUsers || 0,
    totalOperators: userAgg[0]?.totalOperators || 0,
    pendingOperators: userAgg[0]?.pendingOperators || 0,
    totalBatches: batchAgg[0]?.totalBatches || 0,
    totalRevenue: revAgg[0]?.totalRevenue || 0,
    revenueByCategory,
  });
}));

// ---------------- Server-Side Gemini AI Assistant ----------------
app.post('/api/ai/assistant', verifyToken, verifyUser, asyncHandler(async (req, res) => {
  const prompt = String(req.body.prompt || '').trim();
  if (!prompt) return res.status(400).json({ message: 'Prompt is required' });

  const openBatches = await batchesCollection
    .find({ status: 'open', availableKg: { $gt: 0 } })
    .sort({ createdAt: -1 })
    .limit(12)
    .project({ title: 1, cropName: 1, district: 1, pricePerKg: 1, availableKg: 1, farmName: 1 })
    .toArray();

  if (!process.env.GEMINI_API_KEY) {
    const stopwords = new Set([
      'need', 'want', 'some', 'good', 'fresh', 'best', 'this', 'that', 'month',
      'week', 'today', 'please', 'find', 'show', 'give', 'recommend', 'about',
      'from', 'with', 'have', 'looking', 'buy', 'order', 'kg', 'kgs', 'for',
      'the', 'and', 'any', 'near', 'available', 'price',
    ]);
    const query = prompt.toLowerCase();
    const words = query.split(/\W+/).filter((w) => w.length > 2 && !stopwords.has(w));
    const scored = openBatches
      .map((batch) => {
        const primary = `${batch.title} ${batch.cropName} ${batch.district}`.toLowerCase();
        const secondary = `${batch.farmName || ''}`.toLowerCase();
        const score = words.reduce((sum, word) => {
          if (primary.includes(word)) return sum + 3;
          if (secondary.includes(word)) return sum + 1;
          return sum;
        }, 0);
        return { batch, score };
      })
      .sort((a, b) => b.score - a.score);
    const matched = scored.filter((item) => item.score > 0).slice(0, 3).map((item) => item.batch);
    const picks = matched.length ? matched : openBatches.slice(0, 3);
    const lines = picks.map(
      (b) =>
        `- ${b.title} (${b.cropName}) in ${b.district}: BDT ${b.pricePerKg}/kg, ${b.availableKg} kg available from ${b.farmName || 'a verified farm'}`
    );
    const reply = picks.length
      ? `Here are open harvest batches that match your request:\n${lines.join('\n')}\n\nVisit the Harvest Batches page to view details and place a pre-order.`
      : 'There are no open harvest batches right now. Please check back soon.';
    return res.json({ reply, fallback: true });
  }

  const model = process.env.GEMINI_MODEL || 'gemini-2.5-flash';
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(
    process.env.GEMINI_API_KEY
  )}`;

  const aiRes = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      systemInstruction: {
        parts: [
          {
            text: 'You are KrishiHaat Harvest Assistant. Recommend only from the provided open batches when relevant, stay on topic about Bangladeshi farm produce pre-orders, and keep answers concise.',
          },
        ],
      },
      contents: [
        {
          role: 'user',
          parts: [
            {
              text: `Open Batches Context: ${JSON.stringify(openBatches)}\n\nUser Question: ${prompt}`,
            },
          ],
        },
      ],
    }),
  });

  if (aiRes.status === 429) {
    return res.status(429).json({ message: 'AI free-tier limit reached. Please try again shortly.' });
  }
  if (!aiRes.ok) {
    return res.status(502).json({ message: 'Unable to get response from AI assistant' });
  }

  const aiData = await aiRes.json();
  const reply =
    aiData?.candidates?.[0]?.content?.parts?.[0]?.text ||
    'No recommendations available right now.';
  res.json({ reply });
}));

// ---------------- Central Error Handler ----------------
app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.status || 500).json({ message: err.message || 'Internal Server Error' });
});

app.listen(port, () => {
  console.log(`Server listening on port ${port}`);
});

export default app;
