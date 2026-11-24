import { authTables } from "@convex-dev/auth/server";
import { defineSchema, defineTable } from "convex/server";
import { Infer, v } from "convex/values";

// default user roles. can add / remove based on the project as needed
export const ROLES = {
  ADMIN: "admin",
  USER: "user",
  MEMBER: "member",
} as const;

export const roleValidator = v.union(
  v.literal(ROLES.ADMIN),
  v.literal(ROLES.USER),
  v.literal(ROLES.MEMBER),
);
export type Role = Infer<typeof roleValidator>;

const schema = defineSchema(
  {
    // default auth tables using convex auth.
    ...authTables, // do not remove or modify

    // the users table is the default users table that is brought in by the authTables
    users: defineTable({
      name: v.optional(v.string()), // name of the user. do not remove
      image: v.optional(v.string()), // image of the user. do not remove
      email: v.optional(v.string()), // email of the user. do not remove
      emailVerificationTime: v.optional(v.number()), // email verification time. do not remove
      isAnonymous: v.optional(v.boolean()), // is the user anonymous. do not remove

      role: v.optional(roleValidator), // role of the user. do not remove
    }).index("email", ["email"]), // index for the email. do not remove or modify

    // PhishGuard scan records — session-scoped history + raw material for
    // the future admin analytics dashboard.
    scans: defineTable({
      sessionId: v.string(), // anonymous session key (no auth in v1)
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
