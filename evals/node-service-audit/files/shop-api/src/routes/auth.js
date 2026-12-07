const express = require('express');
const users = require('../store/users');
const { hashPassword, verifyPassword } = require('../auth/password');
const { issueToken } = require('../auth/token');
const { generateOtp, generateResetToken } = require('../auth/otp');
const mailer = require('../services/mailer');
const sms = require('../services/sms');

const router = express.Router();

router.post('/register', async (req, res) => {
  const { email, phone, password } = req.body;
  const user = await users.create({ email, phone, passwordHash: hashPassword(password), role: 'customer' });
  res.status(201).json({ id: user.id });
});

router.post('/login', async (req, res) => {
  const user = await users.findByEmail(req.body.email);
  if (!user || !verifyPassword(req.body.password, user.passwordHash)) {
    return res.status(401).json({ error: 'wrong email or password' });
  }
  res.json({ token: issueToken(user) });
});

router.post('/otp', async (req, res) => {
  const code = generateOtp();
  await users.saveOtp(req.body.phone, code, Date.now() + 5 * 60 * 1000);
  await sms.send(req.body.phone, `Your code is ${code}`);
  res.status(204).end();
});

router.post('/otp/verify', async (req, res) => {
  const user = await users.findByOtp(req.body.phone, req.body.code);
  if (!user) {
    return res.status(401).json({ error: 'wrong or expired code' });
  }
  res.json({ token: issueToken(user) });
});

router.post('/forgot-password', async (req, res) => {
  const user = await users.findByEmail(req.body.email);
  if (user) {
    const token = generateResetToken(user.email);
    await users.saveResetToken(user.id, token, Date.now() + 60 * 60 * 1000);
    await mailer.send(user.email, 'Reset your password', `https://shop.example/reset?token=${token}`);
  }
  res.status(204).end();
});

router.post('/reset-password', async (req, res) => {
  const user = await users.findByResetToken(req.body.token);
  if (!user) {
    return res.status(400).json({ error: 'link expired' });
  }
  await users.setPassword(user.id, hashPassword(req.body.password));
  res.status(204).end();
});

module.exports = router;
