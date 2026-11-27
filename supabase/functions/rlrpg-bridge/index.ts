import { handle } from "./bridge.ts";

Deno.serve((req) => handle(req, (name) => Deno.env.get(name)));
