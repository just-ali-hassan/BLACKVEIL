import { z } from "zod";
import { InstanceIdSchema } from "./ids.js";

export const AuthTicketMintBodySchema = z
  .object({
    next: z.string().min(1).max(512).optional(),
  })
  .strict();

export type AuthTicketMintBody = z.infer<typeof AuthTicketMintBodySchema>;

export const AuthTicketDataSchema = z
  .object({
    ticket: z.string().min(1),
    expires_at: z.string().datetime(),
    ttl_ms: z.number().int().positive(),
    callback_url: z.string().min(1),
  })
  .strict();

export type AuthTicketData = z.infer<typeof AuthTicketDataSchema>;

export const AuthCallbackQuerySchema = z
  .object({
    ticket: z.string().min(1),
    next: z.string().optional(),
  })
  .strict();

export type AuthCallbackQuery = z.infer<typeof AuthCallbackQuerySchema>;

export const AuthSessionExchangeBodySchema = z
  .object({
    ticket: z.string().min(1).optional(),
    token: z.string().min(1).optional(),
  })
  .strict()
  .refine((val) => (val.ticket !== undefined) !== (val.token !== undefined), {
    message: "Provide exactly one of 'ticket' or 'token'",
  });

export type AuthSessionExchangeBody = z.infer<typeof AuthSessionExchangeBodySchema>;

export const AuthSessionDataSchema = z
  .object({
    authenticated: z.literal(true),
    auth_mode: z.enum(["session", "bearer"]),
    instance_id: InstanceIdSchema,
    csrf_token: z.string().min(1).optional(),
    expires_at: z.string().datetime().optional(),
  })
  .strict();

export type AuthSessionData = z.infer<typeof AuthSessionDataSchema>;
