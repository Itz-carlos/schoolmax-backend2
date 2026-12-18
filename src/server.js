import cors from 'cors';
import 'dotenv/config';
import { createApp } from './app.js';

const { app } = createApp();
const PORT = process.env.PORT || 3000;

app.use(cors());

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
