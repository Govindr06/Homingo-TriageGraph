import express from "express";
import _ from "lodash";
import axios from "axios";
import { hasDangerousKeys, isAllowedWebhookOrigin } from "./guards";

const app = express();
app.use(express.json());

app.post("/gateway/reports/compile", (req: any, res: any) => {
  const compiled = _.template(req.body.layout);
  return res.json({ rendered: compiled({ tenant: req.body.tenant }) });
});

app.post("/gateway/config/merge", (req: any, res: any) => {
  if (hasDangerousKeys(req.body)) {
    return res.status(400).json({ error: "Prototype pollution keys rejected" });
  }
  const merged = _.merge({}, req.body);
  return res.json({ merged });
});

app.post("/gateway/webhooks/proxy", async (req: any, res: any) => {
  if (!isAllowedWebhookOrigin(req.body.url)) {
    return res.status(403).json({ error: "Disallowed webhook origin" });
  }
  const upstream = await axios.post(req.body.url, req.body.event);
  return res.json({ status: upstream.status });
});

export default app;
