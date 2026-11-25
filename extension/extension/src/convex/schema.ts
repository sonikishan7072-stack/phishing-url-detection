import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";

const schema = defineSchema(
  {
    // PhishGuard scan records — session-scoped history + raw material for
    // the analytics dashboard.
    scans: defineTable({
      sessionId: v.string(), // anonymous session key (no auth)
      url: v.string(), // normalized URL that was scanned
      hostname: v.string(),
      verdict: v.union(
        v.literal("safe"),
        v.literal("suspicious"),
        v.literal("malicious"),
      ),
      threatScore: v.number(), // 0 (safe) .. 100 (malicious)
      confidence: v.number(), // 0..100
      model: v.string(),
      latencyMs: v.number(),
      evaluated: v.number(), // features actually computed
      total: v.number(), // features in the full schema
      flagged: v.number(), // suspicious signals fired
      features: v.array(
        v.object({
          key: v.string(),
          name: v.string(),
          category: v.union(
            v.literal("address"),
            v.literal("domain"),
            v.literal("content"),
          ),
          value: v.number(), // -1 | 0 | 1
          level: v.union(
            v.literal("suspicious"),
            v.literal("neutral"),
            v.literal("legitimate"),
          ),
          detail: v.string(),
          weight: v.number(),
        }),
      ),
      createdAt: v.number(),
    }).index("by_session", ["sessionId", "createdAt"]),
  },
  {
    schemaValidation: false,
  },
);

export default schema;
