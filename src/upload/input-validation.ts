import { z } from 'zod';
import {
  emailSchema,
  formResponsesSchema,
  s3KeySchema,
  webhookUrlSchema,
} from './validation-schemas.js';

export interface ValidationResult {
  valid: boolean;
  error?: string;
  code?: string;
}

export function validateS3Key(key: string): ValidationResult {
  try {
    s3KeySchema.parse(key);
    return { valid: true };
  } catch (error) {
    if (error instanceof z.ZodError) {
      return {
        valid: false,
        error: error.errors[0]?.message ?? 'Invalid S3 key',
        code: 'INVALID_S3_KEY',
      };
    }
    return {
      valid: false,
      error: 'Invalid S3 key',
      code: 'INVALID_S3_KEY',
    };
  }
}

export function validateEmail(email: string): ValidationResult {
  try {
    emailSchema.parse(email);
    return { valid: true };
  } catch (error) {
    if (error instanceof z.ZodError) {
      return {
        valid: false,
        error: error.errors[0]?.message ?? 'Invalid email address',
        code: 'INVALID_EMAIL',
      };
    }
    return {
      valid: false,
      error: 'Invalid email address',
      code: 'INVALID_EMAIL',
    };
  }
}

export function validateUrl(
  url: string,
  options?: { allowedProtocols?: string[] }
): ValidationResult {
  try {
    const protocols = options?.allowedProtocols ?? ['http:', 'https:'];
    const urlObj = new URL(url);

    if (!protocols.includes(urlObj.protocol)) {
      return {
        valid: false,
        error: `URL must use one of the following protocols: ${protocols.join(', ')}`,
        code: 'INVALID_URL_PROTOCOL',
      };
    }

    if (url.length > 2048) {
      return {
        valid: false,
        error: 'URL must be 2048 characters or less',
        code: 'URL_TOO_LONG',
      };
    }

    return { valid: true };
  } catch {
    return {
      valid: false,
      error: 'Invalid URL format',
      code: 'INVALID_URL',
    };
  }
}

export function validateWebhookUrl(url: string): ValidationResult {
  try {
    webhookUrlSchema.parse(url);
    return { valid: true };
  } catch (error) {
    if (error instanceof z.ZodError) {
      return {
        valid: false,
        error: error.errors[0]?.message ?? 'Invalid webhook URL',
        code: 'INVALID_WEBHOOK_URL',
      };
    }
    return {
      valid: false,
      error: 'Invalid webhook URL',
      code: 'INVALID_WEBHOOK_URL',
    };
  }
}

export function validateFormResponses(
  responses: Record<string, unknown>,
  schema?: z.ZodSchema
): ValidationResult {
  try {
    (schema ?? formResponsesSchema).parse(responses);
    return { valid: true };
  } catch (error) {
    if (error instanceof z.ZodError) {
      return {
        valid: false,
        error: error.errors[0]?.message ?? 'Invalid form responses',
        code: 'INVALID_FORM_RESPONSES',
      };
    }
    return {
      valid: false,
      error: 'Invalid form responses',
      code: 'INVALID_FORM_RESPONSES',
    };
  }
}
