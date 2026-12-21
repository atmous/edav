import { handle } from "../src/core.js";
export const onRequest = ({ request, env }) => handle(request, env);
