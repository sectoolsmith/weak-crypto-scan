// Fills the demo store with made-up customers and orders.
const users = require('../src/store/users');
const orders = require('../src/store/orders');
const { hashPassword } = require('../src/auth/password');

const products = ['serum', 'cleanser', 'sunscreen', 'toner', 'mask'];

function pick(list) {
  return list[Math.floor(Math.random() * list.length)];
}

async function main() {
  for (let i = 1; i <= 25; i += 1) {
    const user = await users.create({ email: `demo${i}@shop.example`, phone: `+1555010${String(i).padStart(4, '0')}`, passwordHash: hashPassword('demo'), role: 'customer' });
    const count = 1 + Math.floor(Math.random() * 3);
    for (let j = 0; j < count; j += 1) {
      await orders.create({ id: `seed-${i}-${j}`, userId: user.id, items: [pick(products), pick(products)] });
    }
  }
  console.log('seeded');
}

main();
