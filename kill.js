#!/usr/bin/env node
"use strict";

const http = require("http");

const PORT = process.env.APP_PORT || 3000;
const API_KEY = process.env.API_KEY || "";

const options = {
  hostname: "localhost",
  port: PORT,
  path: "/admin/shutdown",
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    ...(API_KEY ? { Authorization: `Bearer ${API_KEY}` } : {}),
  },
};

const req = http.request(options, (res) => {
  let body = "";
  res.on("data", (chunk) => { body += chunk; });
  res.on("end", () => {
    console.log(`Shutdown response (${res.statusCode}):`, body);
    process.exit(res.statusCode === 200 ? 0 : 1);
  });
});

req.on("error", (err) => {
  console.error("Failed to reach server:", err.message);
  process.exit(1);
});

req.end();
