/**
 * RYG STREAMING - Threats Service
 * Anti-Kuakers system for threat monitoring and management
 */

import { Injectable, Logger } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { RedisService } from '../redis/redis.service';
import { ThreatLevel, ThreatType, UserRole } from '@prisma/client';

export interface ThreatStats {
  totalThreats: number;
  byLevel: Record<ThreatLevel, number>;
  byType: Record<ThreatType, number>;
  last24Hours: number;
  blockedIPs: number;
}

export interface GeoThreatData {
  country: string;
  count: number;
  coordinates: [number, number];
  threats: Array<{
    id: string;
    type: ThreatType;
    level: ThreatLevel;
    detectedAt: Date;
  }>;
}

@Injectable()
export class ThreatsService {
  private readonly logger = new Logger(ThreatsService.name);

  constructor(
    private prisma: PrismaService,
    private redis: RedisService,
  ) {}

  /**
   * Get threat statistics
   */
  async getStats(): Promise<ThreatStats> {
    const [
      totalThreats,
      byLevel,
      byType,
      last24Hours,
      blockedIPs,
    ] = await Promise.all([
      this.prisma.threatLog.count(),
      this.prisma.threatLog.groupBy({
        by: ['level'],
        _count: { level: true },
      }),
      this.prisma.threatLog.groupBy({
        by: ['type'],
        _count: { type: true },
      }),
      this.prisma.threatLog.count({
        where: {
          detectedAt: {
            gte: new Date(Date.now() - 24 * 60 * 60 * 1000),
          },
        },
      }),
      this.prisma.iPBan.count({
        where: { isActive: true },
      }),
    ]);

    return {
      totalThreats,
      byLevel: byLevel.reduce((acc, curr) => ({
        ...acc,
        [curr.level]: curr._count.level,
      }), {} as Record<ThreatLevel, number>),
      byType: byType.reduce((acc, curr) => ({
        ...acc,
        [curr.type]: curr._count.type,
      }), {} as Record<ThreatType, number>),
      last24Hours,
      blockedIPs,
    };
  }

  /**
   * Get recent threats with pagination
   */
  async getRecentThreats(page: number = 1, limit: number = 50) {
    const skip = (page - 1) * limit;

    const [threats, total] = await Promise.all([
      this.prisma.threatLog.findMany({
        orderBy: { detectedAt: 'desc' },
        skip,
        take: limit,
        include: {
          ban: {
            select: {
              isActive: true,
              expiresAt: true,
            },
          },
        },
      }),
      this.prisma.threatLog.count(),
    ]);

    return {
      threats,
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.ceil(total / limit),
      },
    };
  }

  /**
   * Get threats by IP
   */
  async getThreatsByIP(ipAddress: string) {
    return this.prisma.threatLog.findMany({
      where: { ipAddress },
      orderBy: { detectedAt: 'desc' },
      include: {
        ban: true,
      },
    });
  }

  /**
   * Get geographic threat data for map
   */
  async getGeoThreats(): Promise<GeoThreatData[]> {
    const threats = await this.prisma.threatLog.findMany({
      where: {
        latitude: { not: null },
        longitude: { not: null },
      },
      select: {
        id: true,
        type: true,
        level: true,
        ipCountry: true,
        latitude: true,
        longitude: true,
        detectedAt: true,
      },
      orderBy: { detectedAt: 'desc' },
      take: 1000,
    });

    // Group by country
    const grouped = threats.reduce((acc, threat) => {
      const country = threat.ipCountry || 'Unknown';
      if (!acc[country]) {
        acc[country] = {
          country,
          count: 0,
          coordinates: [threat.longitude!, threat.latitude!],
          threats: [],
        };
      }
      acc[country].count++;
      acc[country].threats.push({
        id: threat.id,
        type: threat.type,
        level: threat.level,
        detectedAt: threat.detectedAt,
      });
      return acc;
    }, {} as Record<string, GeoThreatData>);

    return Object.values(grouped);
  }

  /**
   * Ban IP address
   */
  async banIP(
    ipAddress: string,
    reason: string,
    bannedBy: string,
    hours?: number,
  ) {
    // Check if already banned
    const existing = await this.prisma.iPBan.findUnique({
      where: { ipAddress },
    });

    if (existing) {
      // Update existing ban
      return this.prisma.iPBan.update({
        where: { id: existing.id },
        data: {
          isActive: true,
          reason,
          bannedBy,
          bannedAt: new Date(),
          expiresAt: hours ? new Date(Date.now() + hours * 60 * 60 * 1000) : null,
        },
      });
    }

    // Create new ban
    const ban = await this.prisma.iPBan.create({
      data: {
        ipAddress,
        reason,
        bannedBy,
        expiresAt: hours ? new Date(Date.now() + hours * 60 * 60 * 1000) : null,
      },
    });

    // Cache in Redis
    await this.redis.setex(`ban:${ipAddress}`, hours ? hours * 3600 : 86400, '1');

    // Update related threat logs
    await this.prisma.threatLog.updateMany({
      where: { ipAddress, actionTaken: 'LOGGED' },
      data: { actionTaken: 'BANNED', banId: ban.id },
    });

    this.logger.warn(`IP banned: ${ipAddress} by ${bannedBy} - Reason: ${reason}`);

    return ban;
  }

  /**
   * Unban IP address
   */
  async unbanIP(ipAddress: string, unbannedBy: string) {
    const ban = await this.prisma.iPBan.updateMany({
      where: { ipAddress },
      data: {
        isActive: false,
        expiresAt: new Date(),
      },
    });

    // Remove from Redis
    await this.redis.del(`ban:${ipAddress}`);

    this.logger.log(`IP unbanned: ${ipAddress} by ${unbannedBy}`);

    return ban;
  }

  /**
   * Get all banned IPs
   */
  async getBannedIPs(page: number = 1, limit: number = 50) {
    const skip = (page - 1) * limit;

    const [bans, total] = await Promise.all([
      this.prisma.iPBan.findMany({
        where: { isActive: true },
        orderBy: { bannedAt: 'desc' },
        skip,
        take: limit,
      }),
      this.prisma.iPBan.count({ where: { isActive: true } }),
    ]);

    return {
      bans,
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.ceil(total / limit),
      },
    };
  }

  /**
   * Get real-time threat feed (for WebSocket)
   */
  async getRealtimeFeed(lastId?: string) {
    const where = lastId
      ? { id: { gt: lastId } }
      : { detectedAt: { gte: new Date(Date.now() - 5 * 60 * 1000) } };

    return this.prisma.threatLog.findMany({
      where,
      orderBy: { detectedAt: 'desc' },
      take: 50,
    });
  }

  /**
   * Get threat trends
   */
  async getTrends(days: number = 7) {
    const startDate = new Date(Date.now() - days * 24 * 60 * 60 * 1000);

    const threats = await this.prisma.threatLog.findMany({
      where: {
        detectedAt: { gte: startDate },
      },
      select: {
        detectedAt: true,
        level: true,
        type: true,
      },
    });

    // Group by day
    const daily = threats.reduce((acc, threat) => {
      const day = threat.detectedAt.toISOString().split('T')[0];
      if (!acc[day]) {
        acc[day] = { count: 0, byLevel: {}, byType: {} };
      }
      acc[day].count++;
      acc[day].byLevel[threat.level] = (acc[day].byLevel[threat.level] || 0) + 1;
      acc[day].byType[threat.type] = (acc[day].byType[threat.type] || 0) + 1;
      return acc;
    }, {} as Record<string, any>);

    return Object.entries(daily).map(([date, data]) => ({
      date,
      ...data,
    }));
  }

  /**
   * Add known IP range
   */
  async addKnownIPRange(
    startIP: string,
    endIP: string,
    provider: string,
    type: string,
    country?: string,
    asn?: string,
  ) {
    return this.prisma.knownIPRange.create({
      data: {
        startIP,
        endIP,
        provider,
        type,
        country,
        asn,
      },
    });
  }

  /**
   * Get top threat sources
   */
  async getTopSources(limit: number = 10) {
    return this.prisma.threatLog.groupBy({
      by: ['ipAddress', 'ipCountry'],
      _count: { ipAddress: true },
      orderBy: { _count: { ipAddress: 'desc' } },
      take: limit,
    });
  }

  /**
   * Get system health status
   */
  async getSystemHealth() {
    const [
      redisHealth,
      recentThreats,
      activeBans,
      dbConnections,
    ] = await Promise.all([
      this.redis.isHealthy(),
      this.prisma.threatLog.count({
        where: {
          detectedAt: { gte: new Date(Date.now() - 60 * 60 * 1000) },
        },
      }),
      this.prisma.iPBan.count({ where: { isActive: true } }),
      // This would need actual DB connection monitoring
      Promise.resolve(0),
    ]);

    return {
      redis: redisHealth ? 'healthy' : 'unhealthy',
      recentThreats,
      activeBans,
      status: redisHealth ? 'operational' : 'degraded',
    };
  }
}
