import 'dotenv/config';
import cors from 'cors';
import express from 'express';
import crypto from 'crypto';
import { MongoClient, ObjectId } from 'mongodb';
import { jwtVerify, createRemoteJWKSet } from 'jose';

const port = process.env.PORT || 5000;
const app = express();

const allowedOrigins = (
  process.env.CORS_ORIGINS ||
  'http://localhost:3000,https://krishihaat.vercel.app'
)
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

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

// Optional JWKS verifier for BetterAuth/OIDC tokens + HS256 JWT fallback
const jwks = process.env.BETTER_AUTH_JWKS_URL
  ? createRemoteJWKSet(new URL(process.env.BETTER_AUTH_JWKS_URL))
  : null;

async function decodeBearerToken(token) {
  if (jwks) {
    const { payload } = await jwtVerify(token, jwks);
    return payload;
  }
  if (process.env.JWT_SECRET) {
    const secret = new TextEncoder().encode(process.env.JWT_SECRET);
    const { payload } = await jwtVerify(token, secret);
    return payload;
  }
  // Dev fallback only if no JWT secret/JWKS is configured
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Malformed token');
  return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
}

// ---------------- Auth & Role Middlewares ----------------
const verifyToken = asyncHandler(async (req, res, next) => {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) return res.status(401).json({ message: 'Unauthorized: missing token' });

  try {
    const payload = await decodeBearerToken(token);
    const email = (payload.email || req.headers['x-user-email'] || '').toLowerCase();
    if (!email) return res.status(401).json({ message: 'Unauthorized: invalid token payload' });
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
    return res.status(403).json({ message: 'Forbidden: buyers only' });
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

  console.log("hello world")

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

// ---------------- Buyer: Orders & Payments ----------------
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
    image: batch.image,
    harvestDate: batch.harvestDate,
    operatorEmail: batch.operatorEmail,
    farmName: batch.farmName,
    buyerName: req.dbUser.name || req.user.name || 'Buyer',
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
  const serverUrl = process.env.SERVER_URL || `http://localhost:${port}`;
  const isSandbox = (process.env.SSLCOMMERZ_SANDBOX || 'true') === 'true';
  const initUrl = isSandbox
    ? 'https://sandbox.sslcommerz.com/gwprocess/v4/api.php'
    : 'https://securepay.sslcommerz.com/gwprocess/v4/api.php';

  const formBody = new URLSearchParams({
    store_id: process.env.SSLCOMMERZ_STORE_ID || '',
    store_passwd: process.env.SSLCOMMERZ_STORE_PASS || '',
    total_amount: String(totalAmount),
    currency: 'BDT',
    tran_id: tranId,
    success_url: `${serverUrl}/api/payment/success`,
    fail_url: `${serverUrl}/api/payment/fail`,
    cancel_url: `${serverUrl}/api/payment/cancel`,
    shipping_method: 'Courier',
    product_name: batch.title,
    product_category: batch.category || 'Agriculture',
    product_profile: 'non-physical-goods',
    cus_name: orderDoc.buyerName,
    cus_email: orderDoc.buyerEmail,
    cus_add1: orderDoc.deliveryAddress,
    cus_city: orderDoc.deliveryDistrict,
    cus_country: 'Bangladesh',
    cus_phone: orderDoc.buyerPhone,
    ship_name: orderDoc.buyerName,
    ship_add1: orderDoc.deliveryAddress,
    ship_city: orderDoc.deliveryDistrict,
    ship_country: 'Bangladesh',
  });

  const sslRes = await fetch(initUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: formBody.toString(),
  });
  const sslData = await sslRes.json();

  if (!sslData?.GatewayPageURL) {
    return res.status(502).json({
      message: 'Failed to initiate SSLCommerz payment',
      orderId: insertRes.insertedId,
      tranId,
    });
  }

  res.status(201).json({
    orderId: insertRes.insertedId,
    tranId,
    totalAmount,
    GatewayPageURL: sslData.GatewayPageURL,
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
  const clientUrl = process.env.CLIENT_URL || 'http://localhost:3000';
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
  const clientUrl = process.env.CLIENT_URL || 'http://localhost:3000';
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
  const clientUrl = process.env.CLIENT_URL || 'http://localhost:3000';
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
  if (!process.env.GEMINI_API_KEY) {
    return res.status(503).json({ message: 'AI service is not configured on server' });
  }

  const openBatches = await batchesCollection
    .find({ status: 'open', availableKg: { $gt: 0 } })
    .limit(12)
    .project({ title: 1, cropName: 1, district: 1, pricePerKg: 1, availableKg: 1, farmName: 1 })
    .toArray();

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
              text: `Open Batches Context: ${JSON.stringify(openBatches)}\n\nBuyer Question: ${prompt}`,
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
