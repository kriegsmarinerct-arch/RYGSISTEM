/**
 * RYG STREAMING - Rate Limit Middleware
 * Dynamic rate limiting with Redis
 */

import { Injectable, NestMiddleware, Logger, HttpException, HttpStatus } from '@nestjs/common';
import { Request, Response, NextFunction } from 'express';
import { RedisService } from '../../redis/redis.service';

interface RateLimitConfig {
  windowMs: number;
  maxRequests: number;
  keyPrefix: string;
}

const RATE_LIMITS: Record<string, RateLimitConfig> = {
  login: {
    windowMs: 5 * 60 * 1000, // 5 minutes
    maxRequests: 5,
    keyPrefix: 'ratelimit:login',
  },
  otp: {
    windowMs: 60 * 1000, // 1 minute
    maxRequests: 3,
    keyPrefix: 'ratelimit:otp',
  },
  default: {
    windowMs: 60 * 1000, // 1 minute
    maxRequests: 60,
    keyPrefix: 'ratelimit:default',
  },
};

@Injectable()
export class RateLimitMiddleware implements NestMiddleware {
  private readonly logger = new Logger(RateLimitMiddleware.name);

  constructor(private redis: RedisService) {}

  async use(req: Request, res: Response, next: NextFunction) {
    const path = req.path;
    const ip = req.ip || 'unknown';
    const userId = (req as any).user?.sub;

    // Determine rate limit config
    let config = RATE_LIMITS.default;
    if (path.includes('login')) {
      config = RATE_LIMITS.login;
    } else if (path.includes('otp')) {
      config = RATE_LIMITS.otp;
    }

    // Create key (user-based if authenticated, IP-based otherwise)
    const key = userId
      ? `${config.keyPrefix}:user:${userId}`
      : `${config.keyPrefix}:ip:${ip}`;

    try {
      // Get current count
      const current = await this.redis.get(key);
      const count = current ? parseInt(current, 10) : 0;

      if (count >= config.maxRequests) {
        this.logger.warn(`Rate limit exceeded for ${key}`);
        
        // Set headers
        res.setHeader('X-Rate-Limit-Remaining', '0');
        res.setHeader('Retry-After', Math.ceil(config.windowMs / 1000).toString());

        throw new HttpException(
          {
            statusCode: HttpStatus.TOO_MANY_REQUESTS,
            message: 'Too many requests, please try again later',
            retryAfter: Math.ceil(config.windowMs / 1000),
          },
          HttpStatus.TOO_MANY_REQUESTS,
        );
      }

      // Increment counter
      const pipeline = this.redis.pipeline();
      pipeline.incr(key);
      pipeline.pexpire(key, config.windowMs);
      await pipeline.exec();

      // Set headers
      res.setHeader('X-Rate-Limit-Remaining', (config.maxRequests - count - 1).toString());
      res.setHeader('X-Rate-Limit-Window', config.windowMs.toString());

      next();
    } catch (error) {
      if (error instanceof HttpException) {
        throw error;
      }
      this.logger.error('Rate limit check failed:', error);
      // Allow request if Redis fails (fail open for availability)
      next();
    }
  }
}
