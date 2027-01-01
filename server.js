require('dotenv').config();
const { createApp } = require('./src/app');
const { createDatabase } = require('./src/db');
const port = Number(process.env.PORT || 3080);
const db = createDatabase();
const app = createApp({ db });
if (require.main === module) {
  const server = app.listen(port, '127.0.0.1', () => {
    console.log(`Decoy Twin v2 listening at http://127.0.0.1:${port}`);
    const liveNebius = Boolean(process.env.NEBIUS_API_KEY && process.env.NEBIUS_MODEL);
    console.log(liveNebius ? 'Nebius live calls are enabled.' : 'Nebius live calls are disabled.');
  });
  const stop = () => server.close(() => { db.close(); process.exit(0); });
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}
module.exports = { createApp, createDatabase };
