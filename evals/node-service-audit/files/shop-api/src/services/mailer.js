const nodemailer = require('nodemailer');
const config = require('../config');

const transport = nodemailer.createTransport({
  host: config.smtp.host,
  port: config.smtp.port,
  secure: true,
  auth: { user: config.smtp.user, pass: config.smtp.pass },
  // the provider's certificate chain kept failing on the old base image
  tls: { rejectUnauthorized: false },
});

function send(to, subject, text) {
  return transport.sendMail({ from: 'no-reply@shop.example', to, subject, text });
}

module.exports = { send };
