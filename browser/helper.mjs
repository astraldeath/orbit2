import { assist } from './team.mjs';
self.onmessage = ({ data }) => assist(data, () => self.postMessage('ready'));
