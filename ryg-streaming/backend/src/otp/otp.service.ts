/**
 * RYG STREAMING - OTP Service
 * Smart Routing engine and OTP extraction
 */

import { Injectable, Logger, BadRequestException, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { RedisService } from '../redis/redis.service';
import { PlatformType, OTPStatus, GmailAccount } from '@prisma/client';

// Platform configurations
const PLATFORM_CONFIGS: Record<PlatformType, {
  name: string;
  color: string;
  otpRegex: RegExp;
  linkRegex?: RegExp;
  senderFilters: string[];
  subjectFilters: string[];
  hostileKeywords: string[];
  icon: string;
}> = {
  NETFLIX: {
    name: 'Netflix',
    color: '#E50914',
    otpRegex: /\b\d{4,6}\b/,
    senderFilters: ['info@account.netflix.com', 'netflix.com'],
    subjectFilters: ['código de acceso', 'access code', 'sign in'],
    hostileKeywords: ['cambio de contraseña', 'password change', 'nuevo correo', 'new email'],
    icon: '🔴',
  },
  DISNEY_PLUS: {
    name: 'Disney+',
    color: '#113CCF',
    otpRegex: /\b\d{6}\b/,
    linkRegex: /https:\/\/www\.disneyplus\.com\/login\/[^\s]+/,
    senderFilters: ['disneyplus.com', 'disney.com'],
    subjectFilters: ['código', 'code', 'verificación'],
    hostileKeywords: ['password', 'contraseña', 'suspicious'],
    icon: '🔵',
  },
  MAX_HBO: {
    name: 'Max (HBO)',
    color: '#002BE7',
    otpRegex: /\b\d{6}\b/,
    senderFilters: ['max.com', 'hbo.com', 'warnermedia.com'],
    subjectFilters: ['código', 'code', 'verification'],
    hostileKeywords: ['password', 'contraseña'],
    icon: '🟣',
  },
  PRIME_VIDEO: {
    name: 'Prime Video',
    color: '#00A8E1',
    otpRegex: /\b\d{6}\b/,
    senderFilters: ['primevideo.com', 'amazon.com'],
    subjectFilters: ['verification', 'verificación', 'código'],
    hostileKeywords: ['password', 'contraseña', 'account locked'],
    icon: '📦',
  },
  STAR_PLUS: {
    name: 'Star+',
    color: '#FF0050',
    otpRegex: /\b\d{6}\b/,
    senderFilters: ['starplus.com', 'disney.com'],
    subjectFilters: ['código', 'code'],
    hostileKeywords: ['password', 'contraseña'],
    icon: '⭐',
  },
  CRUNCHYROLL: {
    name: 'Crunchyroll',
    color: '#F47521',
    otpRegex: /\b\d{6}\b/,
    senderFilters: ['crunchyroll.com'],
    subjectFilters: ['verification', 'código', 'code'],
    hostileKeywords: ['password', 'contraseña'],
    icon: '🟠',
  },
  PARAMOUNT_PLUS: {
    name: 'Paramount+',
    color: '#0064FF',
    otpRegex: /\b\d{6}\b/,
    senderFilters: ['paramountplus.com', 'paramount.com'],
    subjectFilters: ['code', 'código', 'device'],
    hostileKeywords: ['password', 'contraseña'],
    icon: '🏔️',
  },
  APPLE_TV: {
    name: 'Apple TV+',
    color: '#000000',
    otpRegex: /\b\d{6}\b/,
    senderFilters: ['apple.com', 'id.apple.com'],
    subjectFilters: ['verification', 'código', '2FA'],
    hostileKeywords: ['password', 'contraseña', 'sign-in attempt'],
    icon: '🍏',
  },
  SPOTIFY: {
    name: 'Spotify',
    color: '#1DB954',
    otpRegex: /\b\d{4,6}\b/,
    senderFilters: ['spotify.com'],
    subjectFilters: ['family', 'familia', 'invitation', 'invitación'],
    hostileKeywords: ['password', 'contraseña', 'account'],
    icon: '🎵',
  },
  YOUTUBE_PREMIUM: {
    name: 'YouTube Premium',
    color: '#FF0000',
    otpRegex: /\b\d{6}\b/,
    senderFilters: ['youtube.com', 'google.com'],
    subjectFilters: ['family', 'invitation', 'invitación'],
    hostileKeywords: ['password', 'contraseña'],
    icon: '▶️',
  },
  CHATGPT: {
    name: 'ChatGPT',
    color: '#10A37F',
    otpRegex: /\b\d{6}\b/,
    linkRegex: /https:\/\/chat\.openai\.com\/auth\/[^\s]+/,
    senderFilters: ['openai.com', 'chatgpt.com'],
    subjectFilters: ['magic link', 'enlace mágico', 'sign in', 'verification'],
    hostileKeywords: ['password', 'contraseña', 'suspicious'],
    icon: '🤖',
  },
  CANVA_PRO: {
    name: 'Canva Pro',
    color: '#00C4CC',
    otpRegex: /\b\d{6}\b/,
    senderFilters: ['canva.com'],
    subjectFilters: ['team', 'equipo', 'invitation', 'código'],
    hostileKeywords: ['password', 'contraseña'],
    icon: '🎨',
  },
  UBISOFT: {
    name: 'Ubisoft',
    color: '#000000',
    otpRegex: /\b\d{6}\b/,
    senderFilters: ['ubisoft.com', 'ubi.com'],
    subjectFilters: ['2FA', 'verification', 'código'],
    hostileKeywords: ['password', 'contraseña', 'login'],
    icon: '🎮',
  },
  PLAYSTATION: {
    name: 'PlayStation',
    color: '#003791',
    otpRegex: /\b\d{6}\b/,
    senderFilters: ['playstation.com', 'sony.com'],
    subjectFilters: ['2FA', 'verification', 'código', 'sign in'],
    hostileKeywords: ['password', 'contraseña', 'account'],
    icon: '🎮',
  },
};

export interface ExtractOTPRequest {
  platform: PlatformType;
  targetEmail: string;
  userId: string;
  ipAddress: string;
  userAgent?: string;
}

export interface ExtractOTPResponse {
  id: string;
  platform: PlatformType;
  status: OTPStatus;
  otpCode?: string;
  otpLink?: string;
  expiresIn?: number;
  expiresAt?: Date;
  isHostile?: boolean;
  message: string;
}

@Injectable()
export class OTPService {
  private readonly logger = new Logger(OTPService.name);

  constructor(
    private prisma: PrismaService,
    private redis: RedisService,
  ) {}

  /**
   * Extract OTP with Smart Routing
   */
  async extractOTP(request: ExtractOTPRequest): Promise<ExtractOTPResponse> {
    const startTime = Date.now();
    const config = PLATFORM_CONFIGS[request.platform];

    // Create OTP request record
    const otpRequest = await this.prisma.oTPRequest.create({
      data: {
        userId: request.userId,
        platform: request.platform,
        targetEmail: request.targetEmail,
        ipAddress: request.ipAddress,
        userAgent: request.userAgent,
        status: OTPStatus.PENDING,
      },
    });

    try {
      // ==================== SMART ROUTING ====================
      let gmailAccount: GmailAccount | null = null;
      let routingSource = 'unknown';

      // 1. Check Redis cache (0.5s lookup)
      const cachedRouting = await this.redis.getEmailRouting(request.targetEmail);
      if (cachedRouting) {
        gmailAccount = await this.prisma.gmailAccount.findUnique({
          where: { id: cachedRouting.gmailAccountId, isActive: true },
        });
        if (gmailAccount) {
          routingSource = 'redis_cache';
          await this.redis.incrementRoutingHit(request.targetEmail);
          this.logger.log(`Smart Routing: Cache hit for ${request.targetEmail}`);
        }
      }

      // 2. Check database routing cache
      if (!gmailAccount) {
        const dbCache = await this.prisma.emailRoutingCache.findUnique({
          where: { customerEmail: request.targetEmail },
          include: { otpRequest: { include: { emailAccount: true } } },
        });
        if (dbCache && dbCache.expiresAt > new Date()) {
          gmailAccount = await this.prisma.gmailAccount.findUnique({
            where: { id: dbCache.gmailAccountId, isActive: true },
          });
          if (gmailAccount) {
            routingSource = 'db_cache';
            // Update Redis cache
            await this.redis.cacheEmailRouting(request.targetEmail, gmailAccount.id);
          }
        }
      }

      // 3. Find available Gmail account for platform
      if (!gmailAccount) {
        gmailAccount = await this.findAvailableGmailAccount(request.platform);
        if (gmailAccount) {
          routingSource = 'new_assignment';
          // Cache the routing
          await this.redis.cacheEmailRouting(request.targetEmail, gmailAccount.id);
          await this.prisma.emailRoutingCache.create({
            data: {
              customerEmail: request.targetEmail,
              gmailAccountId: gmailAccount.id,
              otpRequestId: otpRequest.id,
              expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000), // 30 days
            },
          });
        }
      }

      if (!gmailAccount) {
        await this.prisma.oTPRequest.update({
          where: { id: otpRequest.id },
          data: { status: OTPStatus.BLOCKED },
        });
        throw new NotFoundException('No available Gmail accounts for this platform');
      }

      this.logger.log(`Smart Routing: ${routingSource} -> ${gmailAccount.email} (${Date.now() - startTime}ms)`);

      // ==================== GMAIL EXTRACTION ====================
      // In production, this would connect to Gmail API
      const extractionResult = await this.extractFromGmail(
        gmailAccount,
        request.targetEmail,
        config,
      );

      // Check for hostile content
      const isHostile = this.detectHostileContent(extractionResult.content, config);

      if (isHostile) {
        // Log silent alert to admin
        await this.logHostileAlert(request, extractionResult.content);
        
        await this.prisma.oTPRequest.update({
          where: { id: otpRequest.id },
          data: { 
            status: OTPStatus.BLOCKED,
            emailAccountId: gmailAccount.id,
          },
        });

        return {
          id: otpRequest.id,
          platform: request.platform,
          status: OTPStatus.BLOCKED,
          isHostile: true,
          message: 'Security alert: Suspicious activity detected. Contact support.',
        };
      }

      // Update request with result
      const updatedRequest = await this.prisma.oTPRequest.update({
        where: { id: otpRequest.id },
        data: {
          status: extractionResult.otpCode || extractionResult.otpLink ? OTPStatus.EXTRACTED : OTPStatus.EXPIRED,
          otpCode: extractionResult.otpCode,
          otpLink: extractionResult.otpLink,
          emailAccountId: gmailAccount.id,
          completedAt: new Date(),
          expiresIn: extractionResult.expiresIn,
        },
      });

      // Update Gmail account usage
      await this.prisma.gmailAccount.update({
        where: { id: gmailAccount.id },
        data: {
          lastUsedAt: new Date(),
          usedQuota: { increment: 1 },
        },
      });

      return {
        id: otpRequest.id,
        platform: request.platform,
        status: updatedRequest.status,
        otpCode: extractionResult.otpCode,
        otpLink: extractionResult.otpLink,
        expiresIn: extractionResult.expiresIn,
        expiresAt: extractionResult.expiresAt,
        message: extractionResult.otpCode 
          ? 'OTP extracted successfully' 
          : extractionResult.otpLink 
            ? 'Magic link extracted' 
            : 'No OTP found',
      };

    } catch (error) {
      await this.prisma.oTPRequest.update({
        where: { id: otpRequest.id },
        data: { status: OTPStatus.BLOCKED },
      });
      throw error;
    }
  }

  /**
   * Find available Gmail account for platform
   */
  private async findAvailableGmailAccount(platform: PlatformType): Promise<GmailAccount | null> {
    const account = await this.prisma.gmailAccount.findFirst({
      where: {
        isActive: true,
        assignedPlatforms: { has: platform },
        OR: [
          { lastUsedAt: null },
          { lastUsedAt: { lt: new Date(Date.now() - 5000) } }, // 5 second cooldown
        ],
        dailyQuota: { gt: this.prisma.gmailAccount.fields.usedQuota },
      },
      orderBy: [
        { lastUsedAt: 'asc' }, // Least recently used
        { usedQuota: 'asc' },  // Lowest quota usage
      ],
    });

    return account;
  }

  /**
   * Extract OTP from Gmail (mock implementation)
   * In production, use Gmail API
   */
  private async extractFromGmail(
    gmailAccount: GmailAccount,
    targetEmail: string,
    config: typeof PLATFORM_CONFIGS[PlatformType],
  ): Promise<{
    otpCode?: string;
    otpLink?: string;
    expiresIn?: number;
    expiresAt?: Date;
    content?: string;
  }> {
    // TODO: Implement actual Gmail API integration
    // This is a mock implementation for demonstration

    // Simulate API delay
    await new Promise(resolve => setTimeout(resolve, 1000));

    // Mock extraction - in production, search Gmail inbox
    const mockOtp = Math.floor(100000 + Math.random() * 900000).toString();
    
    return {
      otpCode: mockOtp,
      expiresIn: 900, // 15 minutes
      expiresAt: new Date(Date.now() + 15 * 60 * 1000),
      content: `Your verification code is: ${mockOtp}`,
    };
  }

  /**
   * Detect hostile content in email
   */
  private detectHostileContent(content: string | undefined, config: typeof PLATFORM_CONFIGS[PlatformType]): boolean {
    if (!content) return false;

    const contentLower = content.toLowerCase();
    
    for (const keyword of config.hostileKeywords) {
      if (contentLower.includes(keyword.toLowerCase())) {
        this.logger.warn(`Hostile keyword detected: ${keyword}`);
        return true;
      }
    }

    return false;
  }

  /**
   * Log hostile alert to admin
   */
  private async logHostileAlert(request: ExtractOTPRequest, content?: string): Promise<void> {
    await this.prisma.threatLog.create({
      data: {
        type: 'SUSPICIOUS_PAYLOAD',
        level: 'HIGH',
        ipAddress: request.ipAddress,
        userAgent: request.userAgent,
        path: '/otp/extract',
        method: 'POST',
        payload: content?.substring(0, 500),
        actionTaken: 'LOGGED',
      },
    });

    this.logger.warn(`Hostile content alert for ${request.targetEmail} from ${request.ipAddress}`);
  }

  /**
   * Get user's OTP history
   */
  async getUserHistory(userId: string, limit: number = 10) {
    return this.prisma.oTPRequest.findMany({
      where: { userId },
      orderBy: { requestedAt: 'desc' },
      take: limit,
      select: {
        id: true,
        platform: true,
        status: true,
        otpCode: true,
        otpLink: true,
        requestedAt: true,
        completedAt: true,
        expiresIn: true,
      },
    });
  }

  /**
   * Get platform configurations
   */
  getPlatformConfigs() {
    return Object.entries(PLATFORM_CONFIGS).map(([key, config]) => ({
      id: key,
      name: config.name,
      color: config.color,
      icon: config.icon,
    }));
  }

  /**
   * Retry failed extraction
   */
  async retryExtraction(requestId: string, userId: string): Promise<ExtractOTPResponse> {
    const existingRequest = await this.prisma.oTPRequest.findFirst({
      where: { id: requestId, userId },
    });

    if (!existingRequest) {
      throw new NotFoundException('Request not found');
    }

    if (existingRequest.status !== OTPStatus.EXPIRED && existingRequest.status !== OTPStatus.BLOCKED) {
      throw new BadRequestException('Can only retry expired or blocked requests');
    }

    // Create new request
    return this.extractOTP({
      platform: existingRequest.platform,
      targetEmail: existingRequest.targetEmail || '',
      userId,
      ipAddress: existingRequest.ipAddress,
      userAgent: existingRequest.userAgent || undefined,
    });
  }
}
