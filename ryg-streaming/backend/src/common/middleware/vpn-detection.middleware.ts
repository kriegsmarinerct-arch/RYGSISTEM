/**
 * RYG STREAMING - VPN/Proxy Detection Middleware
 * Blocks datacenter IPs, VPNs, and proxies
 */

import { Injectable, NestMiddleware, Logger, ForbiddenException } from '@nestjs/common';
import { Request, Response, NextFunction } from 'express';
import { PrismaService } from '../../prisma/prisma.service';
import { RedisService } from '../../redis/redis.service';

// Known datacenter ASNs
const DATACENTER_ASNS = [
  'AS16509', // AWS
  'AS14618', // AWS
  'AS15169', // Google Cloud
  'AS8075',  // Microsoft Azure
  'AS14061', // DigitalOcean
  'AS63949', // Linode
  'AS20473', // Vultr
  'AS16276', // OVH
  'AS12876', // Online.net
  'AS24940', // Hetzner
  'AS51167', // Contabo
  'AS9009',  // M247
  'AS60068', // CDN77
  'AS13335', // Cloudflare
];

// Known VPN providers
const VPN_PROVIDERS = [
  'nordvpn',
  'expressvpn',
  'surfshark',
  'cyberghost',
  'privateinternetaccess',
  'ipvanish',
  'protonvpn',
  'tunnelbear',
  'hidemyass',
  'windscribe',
];

@Injectable()
export class VPNDetectionMiddleware implements NestMiddleware {
  private readonly logger = new Logger(VPNDetectionMiddleware.name);

  constructor(
    private prisma: PrismaService,
    private redis: RedisService,
  ) {}

  async use(req: Request, res: Response, next: NextFunction) {
    const ip = req.ip || req.connection?.remoteAddress || 'unknown';

    // Skip for localhost
    if (ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1') {
      return next();
    }

    try {
      // Check cache first
      const cached = await this.redis.get(`ipcheck:${ip}`);
      if (cached) {
        const result = JSON.parse(cached);
        if (result.isBlocked) {
          this.logger.warn(`Blocked cached VPN/Proxy IP: ${ip}`);
          throw new ForbiddenException('VPN/Proxy connections are not allowed');
        }
        return next();
      }

      // Check known IP ranges in database
      const knownRange = await this.checkKnownRanges(ip);
      if (knownRange) {
        await this.cacheResult(ip, true, knownRange.type);
        this.logger.warn(`Blocked known ${knownRange.type} IP: ${ip} (${knownRange.provider})`);
        throw new ForbiddenException('VPN/Proxy connections are not allowed');
      }

      // Perform IP lookup (in production, use a real API)
      const ipInfo = await this.lookupIP(ip);

      // Check if datacenter
      if (ipInfo.asn && DATACENTER_ASNS.includes(ipInfo.asn)) {
        await this.cacheResult(ip, true, 'DATACENTER');
        await this.logThreat(ip, ipInfo, 'DATACENTER');
        this.logger.warn(`Blocked datacenter IP: ${ip} (${ipInfo.asn})`);
        throw new ForbiddenException('Connections from datacenters are not allowed');
      }

      // Check if VPN/Proxy
      if (ipInfo.isVPN || ipInfo.isProxy || ipInfo.isTor) {
        await this.cacheResult(ip, true, 'VPN_PROXY');
        await this.logThreat(ip, ipInfo, 'VPN_PROXY');
        this.logger.warn(`Blocked VPN/Proxy IP: ${ip}`);
        throw new ForbiddenException('VPN/Proxy connections are not allowed');
      }

      // Check VPN provider in ISP name
      const ispLower = (ipInfo.isp || '').toLowerCase();
      if (VPN_PROVIDERS.some(vpn => ispLower.includes(vpn))) {
        await this.cacheResult(ip, true, 'VPN');
        await this.logThreat(ip, ipInfo, 'VPN');
        this.logger.warn(`Blocked known VPN provider IP: ${ip} (${ipInfo.isp})`);
        throw new ForbiddenException('VPN connections are not allowed');
      }

      // Cache clean result
      await this.cacheResult(ip, false, 'CLEAN');

      next();
    } catch (error) {
      if (error instanceof ForbiddenException) {
        throw error;
      }
      this.logger.error('VPN detection failed:', error);
      // Fail open - allow request if check fails
      next();
    }
  }

  private async checkKnownRanges(ip: string): Promise<{ type: string; provider: string } | null> {
    // Convert IP to integer for range comparison
    const ipInt = this.ipToInt(ip);
    
    const range = await this.prisma.knownIPRange.findFirst({
      where: {
        type: { in: ['DATACENTER', 'VPN', 'PROXY', 'TOR'] },
        // This is a simplified check - in production use proper IP range queries
      },
    });

    if (range) {
      return { type: range.type, provider: range.provider };
    }

    return null;
  }

  private async lookupIP(ip: string): Promise<any> {
    // In production, use ipapi.com, ipinfo.io, or similar
    // For now, return mock data
    
    try {
      // Example using ipapi.co (free tier available)
      const response = await fetch(`https://ipapi.co/${ip}/json/`);
      if (response.ok) {
        const data = await response.json();
        return {
          ip: data.ip,
          country: data.country_name,
          city: data.city,
          asn: data.asn,
          isp: data.org,
          isVPN: false, // ipapi doesn't provide this directly
          isProxy: data.proxy || false,
          isTor: data.tor || false,
          latitude: data.latitude,
          longitude: data.longitude,
        };
      }
    } catch (error) {
      this.logger.warn(`IP lookup failed for ${ip}:`, error);
    }

    // Return default if lookup fails
    return {
      ip,
      country: 'Unknown',
      city: 'Unknown',
      asn: null,
      isp: 'Unknown',
      isVPN: false,
      isProxy: false,
      isTor: false,
      latitude: null,
      longitude: null,
    };
  }

  private async cacheResult(ip: string, isBlocked: boolean, type: string): Promise<void> {
    const ttl = isBlocked ? 86400 : 3600; // 24 hours for blocked, 1 hour for clean
    await this.redis.setex(
      `ipcheck:${ip}`,
      ttl,
      JSON.stringify({ isBlocked, type, checkedAt: new Date().toISOString() })
    );
  }

  private async logThreat(ip: string, ipInfo: any, threatType: string): Promise<void> {
    await this.prisma.threatLog.create({
      data: {
        type: 'VPN_PROXY',
        level: 'HIGH',
        ipAddress: ip,
        ipCountry: ipInfo.country,
        ipCity: ipInfo.city,
        ipASN: ipInfo.asn,
        ipISP: ipInfo.isp,
        latitude: ipInfo.latitude,
        longitude: ipInfo.longitude,
        path: '/',
        method: 'CONNECT',
        actionTaken: 'BLOCKED',
      },
    });
  }

  private ipToInt(ip: string): number {
    return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0) >>> 0;
  }
}
