module.exports = {
  port: process.env.PORT || 3000,
  jwtSecret: process.env.JWT_SECRET || 'dev-only-jwt-secret-7f3k9x2m',
  webhookSecret: process.env.PAYNOVA_WEBHOOK_SECRET,
  paynova: {
    merchantId: process.env.PAYNOVA_MERCHANT_ID,
    merchantKey: process.env.PAYNOVA_MERCHANT_KEY,
    baseUrl: 'https://api.paynova.example/v2',
  },
  smtp: {
    host: process.env.SMTP_HOST || 'smtp.mailroute.example',
    port: 465,
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
  sms: {
    url: process.env.SMS_URL || 'https://api.textbridge.example/v1/messages',
    token: process.env.SMS_TOKEN,
  },
};
