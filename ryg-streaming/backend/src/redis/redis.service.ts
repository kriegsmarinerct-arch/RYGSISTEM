/**
 * RYG STREAMING - Redis Service
 * Smart Routing cache and session storage
 */

import { Injectable, OnModuleInit, OnModuleDestroy, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import Redis from 'ioredis';

@Injectable()
export class RedisService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(RedisService.name);
  private client: Redis;
  private subscriber: Redis;

  constructor(private configService: ConfigService) {}

  async onModuleInit() {
    const redisUrl = this.configService.get('REDIS_URL') || 'redis://localhost:6379';
    const redisPassword = this.configService.get('REDIS_PASSWORD');

    try {
      this.client = new Redis(redisUrl, {
        password: redisPassword || undefined,
        retryStrategy: (times) => {
          const delay = Math.min(times * 50, 2000);
          return delay;
        },
        maxRetriesPerRequest: 3,
      });

      this.subscriber = new Redis(redisUrl, {
        password: redisPassword || undefined,
      });

      this.client.on('connect', () => {
        this.logger.log('✅ Redis connected successfully');
      });

      this.client.on('error', (err) => {
        this.logger.error('❌ Redis error:', err);
      });

      // Test connection
      await this.client.ping();
    } catch (error) {
      this.logger.error('Failed to connect to Redis:', error);
      // Don't throw - allow app to start without Redis
    }
  }

  async onModuleDestroy() {
    await this.client?.quit();
    await this.subscriber?.quit();
    this.logger.log('📴 Redis connection closed');
  }

  // ==================== BASIC OPERATIONS ====================

  async get(key: string): Promise<string | null> {
    try {
      return await this.client.get(key);
    } catch (error) {
      this.logger.error(`Redis GET error for key ${key}:`, error);
      return null;
    }
  }

  async set(key: string, value: string): Promise<void> {
    try {
      await this.client.set(key, value);
    } catch (error) {
      this.logger.error(`Redis SET error for key ${key}:`, error);
    }
  }

  async setex(key: string, seconds: number, value: string): Promise<void> {
    try {
      await this.client.setex(key, seconds, value);
    } catch (error) {
      this.logger.error(`Redis SETEX error for key ${key}:`, error);
    }
  }

  async del(key: string): Promise<void> {
    try {
      await this.client.del(key);
    } catch (error) {
      this.logger.error(`Redis DEL error for key ${key}:`, error);
    }
  }

  async exists(key: string): Promise<boolean> {
    try {
      const result = await this.client.exists(key);
      return result === 1;
    } catch (error) {
      this.logger.error(`Redis EXISTS error for key ${key}:`, error);
      return false;
    }
  }

  async expire(key: string, seconds: number): Promise<void> {
    try {
      await this.client.expire(key, seconds);
    } catch (error) {
      this.logger.error(`Redis EXPIRE error for key ${key}:`, error);
    }
  }

  async ttl(key: string): Promise<number> {
    try {
      return await this.client.ttl(key);
    } catch (error) {
      this.logger.error(`Redis TTL error for key ${key}:`, error);
      return -1;
    }
  }

  // ==================== HASH OPERATIONS ====================

  async hget(key: string, field: string): Promise<string | null> {
    try {
      return await this.client.hget(key, field);
    } catch (error) {
      this.logger.error(`Redis HGET error:`, error);
      return null;
    }
  }

  async hset(key: string, field: string, value: string): Promise<void> {
    try {
      await this.client.hset(key, field, value);
    } catch (error) {
      this.logger.error(`Redis HSET error:`, error);
    }
  }

  async hgetall(key: string): Promise<Record<string, string>> {
    try {
      return await this.client.hgetall(key);
    } catch (error) {
      this.logger.error(`Redis HGETALL error:`, error);
      return {};
    }
  }

  async hdel(key: string, field: string): Promise<void> {
    try {
      await this.client.hdel(key, field);
    } catch (error) {
      this.logger.error(`Redis HDEL error:`, error);
    }
  }

  // ==================== LIST OPERATIONS ====================

  async lpush(key: string, value: string): Promise<void> {
    try {
      await this.client.lpush(key, value);
    } catch (error) {
      this.logger.error(`Redis LPUSH error:`, error);
    }
  }

  async rpop(key: string): Promise<string | null> {
    try {
      return await this.client.rpop(key);
    } catch (error) {
      this.logger.error(`Redis RPOP error:`, error);
      return null;
    }
  }

  async lrange(key: string, start: number, stop: number): Promise<string[]> {
    try {
      return await this.client.lrange(key, start, stop);
    } catch (error) {
      this.logger.error(`Redis LRANGE error:`, error);
      return [];
    }
  }

  // ==================== SET OPERATIONS ====================

  async sadd(key: string, member: string): Promise<void> {
    try {
      await this.client.sadd(key, member);
    } catch (error) {
      this.logger.error(`Redis SADD error:`, error);
    }
  }

  async sismember(key: string, member: string): Promise<boolean> {
    try {
      const result = await this.client.sismember(key, member);
      return result === 1;
    } catch (error) {
      this.logger.error(`Redis SISMEMBER error:`, error);
      return false;
    }
  }

  // ==================== PIPELINE ====================

  pipeline(): Redis.Pipeline {
    return this.client.pipeline();
  }

  // ==================== SMART ROUTING CACHE ====================

  /**
   * Cache email to Gmail account mapping
   */
  async cacheEmailRouting(
    customerEmail: string,
    gmailAccountId: string,
    ttl: number = 86400, // 24 hours default
  ): Promise<void> {
    const key = `routing:${customerEmail.toLowerCase()}`;
    const value = JSON.stringify({
      gmailAccountId,
      cachedAt: new Date().toISOString(),
    });
    await this.setex(key, ttl, value);
  }

  /**
   * Get cached email routing
   */
  async getEmailRouting(customerEmail: string): Promise<{ gmailAccountId: string; cachedAt: string } | null> {
    const key = `routing:${customerEmail.toLowerCase()}`;
    const cached = await this.get(key);
    if (cached) {
      return JSON.parse(cached);
    }
    return null;
  }

  /**
   * Increment hit counter for routing cache
   */
  async incrementRoutingHit(customerEmail: string): Promise<void> {
    const key = `routing:hits:${customerEmail.toLowerCase()}`;
    await this.client.incr(key);
    await this.expire(key, 86400);
  }

  /**
   * Get routing cache stats
   */
  async getRoutingStats(customerEmail: string): Promise<{ hits: number }> {
    const key = `routing:hits:${customerEmail.toLowerCase()}`;
    const hits = await this.get(key);
    return { hits: hits ? parseInt(hits, 10) : 0 };
  }

  // ==================== SESSION MANAGEMENT ====================

  async storeSession(sessionId: string, data: any, ttl: number = 3600): Promise<void> {
    const key = `session:${sessionId}`;
    await this.setex(key, ttl, JSON.stringify(data));
  }

  async getSession(sessionId: string): Promise<any | null> {
    const key = `session:${sessionId}`;
    const data = await this.get(key);
    return data ? JSON.parse(data) : null;
  }

  async deleteSession(sessionId: string): Promise<void> {
    const key = `session:${sessionId}`;
    await this.del(key);
  }

  // ==================== RATE LIMITING ====================

  async incrementRateLimit(key: string, windowMs: number): Promise<number> {
    const multi = this.client.multi();
    multi.incr(key);
    multi.pexpire(key, windowMs);
    const results = await multi.exec();
    return results ? (results[0][1] as number) : 0;
  }

  async getRateLimitCount(key: string): Promise<number> {
    const count = await this.get(key);
    return count ? parseInt(count, 10) : 0;
  }

  // ==================== PUB/SUB ====================

  async publish(channel: string, message: string): Promise<void> {
    try {
      await this.client.publish(channel, message);
    } catch (error) {
      this.logger.error(`Redis PUBLISH error:`, error);
    }
  }

  async subscribe(channel: string, callback: (message: string) => void): Promise<void> {
    try {
      await this.subscriber.subscribe(channel);
      this.subscriber.on('message', (ch, message) => {
        if (ch === channel) {
          callback(message);
        }
      });
    } catch (error) {
      this.logger.error(`Redis SUBSCRIBE error:`, error);
    }
  }

  // ==================== HEALTH CHECK ====================

  async isHealthy(): Promise<boolean> {
    try {
      await this.client.ping();
      return true;
    } catch {
      return false;
    }
  }
}
