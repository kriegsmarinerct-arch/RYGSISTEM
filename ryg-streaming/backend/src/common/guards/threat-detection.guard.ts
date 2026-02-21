/**
 * RYG STREAMING - Threat Detection Guard
 * Anti-Kuakers system integration
 */

import {
  Injectable,
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Logger,
} from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import { RedisService } from '../../redis/redis.service';

// Patterns for threat detection
const SQL_INJECTION_PATTERNS = [
  /(\%27)|(\')|(\-\-)|(\%23)|(#)/i,
  /((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))/i,
  /\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))/i,
  /((\%27)|(\'))union/i,
  /exec(\s|\+)+(s|x)p\w+/i,
  /UNION\s+SELECT/i,
  /INSERT\s+INTO/i,
  /DELETE\s+FROM/i,
  /DROP\s+TABLE/i,
];

const XSS_PATTERNS = [
  /<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi,
  /javascript:/gi,
  /on\w+\s*=/gi,
  /<iframe/gi,
  /<object/gi,
  /<embed/gi,
];

const DIRECTORY_TRAVERSAL_PATTERNS = [
  /\.\.\//g,
  /\.\.\\/g,
  /%2e%2e%2f/gi,
  /%252e%252e%252f/gi,
  /etc\/passwd/gi,
  /windows\/system32/gi,
];

const SUSPICIOUS_PAYLOADS = [
  /eval\s*\(/gi,
  /Function\s*\(/gi,
  /setTimeout\s*\(/gi,
  /setInterval\s*\(/gi,
];

@Injectable()
export class ThreatDetectionGuard implements CanActivate {
  private readonly logger = new Logger(ThreatDetectionGuard.name);

  constructor(
    private prisma: PrismaService,
    private redis: RedisService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest();
    const { body, query, params, headers, url, method } = request;
    const ip = request.ip || request.connection?.remoteAddress || 'unknown';
    const userAgent = headers['user-agent'] || 'unknown';

    // Check if IP is banned
    const isBanned = await this.isIPBanned(ip);
    if (isBanned) {
      this.logger.warn(`Blocked banned IP: ${ip}`);
      throw new ForbiddenException('Access denied');
    }

    // Analyze request for threats
    const threats = await this.analyzeRequest({
      body,
      query,
      params,
      headers,
      url,
      method,
      ip,
      userAgent,
    });

    if (threats.length > 0) {
      // Log threat
      await this.logThreat(threats, { ip, userAgent, url, method, headers });

      // Check threat level
      const criticalThreat = threats.find(t => t.level === 'CRITICAL');
      if (criticalThreat) {
        // Ban IP immediately
        await this.banIP(ip, criticalThreat.type, 'Auto-ban for critical threat');
        throw new ForbiddenException('Security violation detected');
      }

      // For high threats, block the request
      const highThreat = threats.find(t => t.level === 'HIGH');
      if (highThreat) {
        throw new ForbiddenException('Suspicious activity detected');
      }
    }

    return true;
  }

  private async analyzeRequest(data: {
    body: any;
    query: any;
    params: any;
    headers: any;
    url: string;
    method: string;
    ip: string;
    userAgent: string;
  }): Promise<Array<{ type: string; level: string; details: string }>> {
    const threats: Array<{ type: string; level: string; details: string }> = [];

    const allInput = JSON.stringify({
      body: data.body,
      query: data.query,
      params: data.params,
    });

    // Check SQL Injection
    for (const pattern of SQL_INJECTION_PATTERNS) {
      if (pattern.test(allInput)) {
        threats.push({
          type: 'SQL_INJECTION',
          level: 'CRITICAL',
          details: `Pattern matched: ${pattern.source}`,
        });
        break;
      }
    }

    // Check XSS
    for (const pattern of XSS_PATTERNS) {
      if (pattern.test(allInput)) {
        threats.push({
          type: 'XSS_ATTACK',
          level: 'CRITICAL',
          details: `Pattern matched: ${pattern.source}`,
        });
        break;
      }
    }

    // Check Directory Traversal
    for (const pattern of DIRECTORY_TRAVERSAL_PATTERNS) {
      if (pattern.test(data.url) || pattern.test(allInput)) {
        threats.push({
          type: 'DIRECTORY_TRAVERSAL',
          level: 'HIGH',
          details: `Pattern matched: ${pattern.source}`,
        });
        break;
      }
    }

    // Check Suspicious Payloads
    for (const pattern of SUSPICIOUS_PAYLOADS) {
      if (pattern.test(allInput)) {
        threats.push({
          type: 'SUSPICIOUS_PAYLOAD',
          level: 'MEDIUM',
          details: `Pattern matched: ${pattern.source}`,
        });
      }
    }

    return threats;
  }

  private async isIPBanned(ip: string): Promise<boolean> {
    // Check Redis cache first
    const cached = await this.redis.get(`ban:${ip}`);
    if (cached) {
      return true;
    }

    // Check database
    const ban = await this.prisma.iPBan.findFirst({
      where: {
        ipAddress: ip,
        isActive: true,
        OR: [
          { expiresAt: null },
          { expiresAt: { gt: new Date() } },
        ],
      },
    });

    if (ban) {
      // Cache the ban
      await this.redis.setex(`ban:${ip}`, 3600, '1');
      return true;
    }

    return false;
  }

  private async banIP(ip: string, reason: string, bannedBy: string): Promise<void> {
    await this.prisma.iPBan.create({
      data: {
        ipAddress: ip,
        reason,
        bannedBy,
        expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000), // 24 hours
      },
    });

    await this.redis.setex(`ban:${ip}`, 86400, '1');
    this.logger.warn(`IP banned: ${ip} - Reason: ${reason}`);
  }

  private async logThreat(
    threats: Array<{ type: string; level: string; details: string }>,
    context: { ip: string; userAgent: string; url: string; method: string; headers: any },
  ): Promise<void> {
    for (const threat of threats) {
      await this.prisma.threatLog.create({
        data: {
          type: threat.type as any,
          level: threat.level as any,
          ipAddress: context.ip,
          userAgent: context.userAgent,
          path: context.url,
          method: context.method,
          payload: threat.details,
          headers: context.headers,
          actionTaken: threat.level === 'CRITICAL' ? 'BANNED' : 'LOGGED',
        },
      });
    }
  }
}
