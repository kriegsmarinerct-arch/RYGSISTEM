/**
 * RYG STREAMING - Authentication Service
 * JWT with bcrypt, refresh tokens, and rotation
 */

import {
  Injectable,
  UnauthorizedException,
  BadRequestException,
  ConflictException,
  Logger,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { PrismaService } from '../prisma/prisma.service';
import { RedisService } from '../redis/redis.service';
import * as bcrypt from 'bcrypt';
import { User, UserRole, UserStatus } from '@prisma/client';

// DTOs
export class RegisterDto {
  email: string;
  password: string;
  username: string;
  firstName?: string;
  lastName?: string;
  phone?: string;
}

export class LoginDto {
  email: string;
  password: string;
  turnstileToken?: string;
}

export class RefreshTokenDto {
  refreshToken: string;
}

export interface TokenPayload {
  sub: string;
  email: string;
  role: UserRole;
  iat?: number;
  exp?: number;
}

export interface AuthResponse {
  user: Omit<User, 'password'>;
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
}

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);
  private readonly SALT_ROUNDS = 12;

  constructor(
    private prisma: PrismaService,
    private jwtService: JwtService,
    private configService: ConfigService,
    private redis: RedisService,
  ) {}

  /**
   * Register a new user
   */
  async register(dto: RegisterDto): Promise<AuthResponse> {
    // Check if email exists
    const existingEmail = await this.prisma.user.findUnique({
      where: { email: dto.email },
    });
    if (existingEmail) {
      throw new ConflictException('Email already registered');
    }

    // Check if username exists
    const existingUsername = await this.prisma.user.findUnique({
      where: { username: dto.username },
    });
    if (existingUsername) {
      throw new ConflictException('Username already taken');
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(dto.password, this.SALT_ROUNDS);

    // Create user
    const user = await this.prisma.user.create({
      data: {
        email: dto.email,
        password: hashedPassword,
        username: dto.username,
        firstName: dto.firstName,
        lastName: dto.lastName,
        phone: dto.phone,
        role: UserRole.USER,
        status: UserStatus.ACTIVE,
      },
    });

    // Create default subscription (7-day trial)
    const trialEnd = new Date();
    trialEnd.setDate(trialEnd.getDate() + 7);

    await this.prisma.subscription.create({
      data: {
        userId: user.id,
        tier: 'BASIC',
        expiresAt: trialEnd,
        maxDailyRequests: 10,
        allowedPlatforms: ['NETFLIX', 'DISNEY_PLUS', 'PRIME_VIDEO'],
      },
    });

    this.logger.log(`New user registered: ${user.email}`);

    // Generate tokens
    return this.generateTokens(user);
  }

  /**
   * Login user
   */
  async login(dto: LoginDto, ipAddress: string, userAgent: string): Promise<AuthResponse> {
    // Verify Turnstile token if in production
    if (this.configService.get('NODE_ENV') === 'production') {
      if (!dto.turnstileToken) {
        throw new BadRequestException('CAPTCHA verification required');
      }
      await this.verifyTurnstile(dto.turnstileToken);
    }

    // Find user
    const user = await this.prisma.user.findUnique({
      where: { email: dto.email },
      include: { subscription: true },
    });

    if (!user) {
      throw new UnauthorizedException('Invalid credentials');
    }

    // Check if user is banned or suspended
    if (user.status === UserStatus.BANNED) {
      throw new UnauthorizedException('Account has been banned');
    }

    if (user.status === UserStatus.SUSPENDED) {
      throw new UnauthorizedException('Account is suspended');
    }

    // Check subscription expiration
    if (user.subscription && user.subscription.expiresAt < new Date()) {
      await this.prisma.user.update({
        where: { id: user.id },
        data: { status: UserStatus.EXPIRED },
      });
      throw new UnauthorizedException('Subscription has expired');
    }

    // Verify password
    const isPasswordValid = await bcrypt.compare(dto.password, user.password);

    if (!isPasswordValid) {
      // Increment failed attempts
      await this.prisma.user.update({
        where: { id: user.id },
        data: {
          failedLoginAttempts: { increment: 1 },
          lastFailedLogin: new Date(),
        },
      });

      // Check if should ban
      if (user.failedLoginAttempts >= 4) {
        await this.prisma.user.update({
          where: { id: user.id },
          data: { status: UserStatus.SUSPENDED },
        });
        throw new UnauthorizedException('Too many failed attempts. Account suspended.');
      }

      throw new UnauthorizedException('Invalid credentials');
    }

    // Reset failed attempts
    await this.prisma.user.update({
      where: { id: user.id },
      data: { failedLoginAttempts: 0 },
    });

    this.logger.log(`User logged in: ${user.email} from ${ipAddress}`);

    // Generate tokens
    return this.generateTokens(user, ipAddress, userAgent);
  }

  /**
   * Refresh access token
   */
  async refreshTokens(dto: RefreshTokenDto, ipAddress: string, userAgent: string): Promise<AuthResponse> {
    try {
      // Verify refresh token
      const payload = this.jwtService.verify(dto.refreshToken, {
        secret: this.configService.get('JWT_REFRESH_SECRET'),
      }) as TokenPayload;

      // Check if token exists in database and is not revoked
      const storedToken = await this.prisma.refreshToken.findFirst({
        where: {
          token: dto.refreshToken,
          revokedAt: null,
          expiresAt: { gt: new Date() },
        },
        include: { user: true },
      });

      if (!storedToken) {
        throw new UnauthorizedException('Invalid refresh token');
      }

      // Revoke old token
      await this.prisma.refreshToken.update({
        where: { id: storedToken.id },
        data: { revokedAt: new Date() },
      });

      // Generate new tokens
      return this.generateTokens(storedToken.user, ipAddress, userAgent, storedToken.id);
    } catch (error) {
      throw new UnauthorizedException('Invalid refresh token');
    }
  }

  /**
   * Logout user
   */
  async logout(refreshToken: string): Promise<void> {
    await this.prisma.refreshToken.updateMany({
      where: { token: refreshToken },
      data: { revokedAt: new Date() },
    });
  }

  /**
   * Logout from all devices
   */
  async logoutAll(userId: string): Promise<void> {
    await this.prisma.refreshToken.updateMany({
      where: { userId, revokedAt: null },
      data: { revokedAt: new Date() },
    });

    // Clear Redis cache for user
    await this.redis.del(`user:${userId}:*`);
  }

  /**
   * Generate JWT tokens
   */
  private async generateTokens(
    user: User,
    ipAddress?: string,
    userAgent?: string,
    rotatedFrom?: string,
  ): Promise<AuthResponse> {
    const payload: TokenPayload = {
      sub: user.id,
      email: user.email,
      role: user.role,
    };

    // Access token
    const accessToken = this.jwtService.sign(payload);
    const accessExp = this.jwtService.decode(accessToken) as { exp: number };

    // Refresh token
    const refreshToken = this.jwtService.sign(payload, {
      secret: this.configService.get('JWT_REFRESH_SECRET'),
      expiresIn: this.configService.get('JWT_REFRESH_EXPIRATION') || '7d',
    });

    // Store refresh token in database
    const refreshExp = this.jwtService.decode(refreshToken) as { exp: number };
    await this.prisma.refreshToken.create({
      data: {
        userId: user.id,
        token: refreshToken,
        ipAddress: ipAddress || 'unknown',
        userAgent: userAgent || 'unknown',
        rotatedFrom,
        expiresAt: new Date(refreshExp.exp * 1000),
      },
    });

    // Remove password from user object
    const { password, ...userWithoutPassword } = user;

    return {
      user: userWithoutPassword as User,
      accessToken,
      refreshToken,
      expiresIn: accessExp.exp,
    };
  }

  /**
   * Verify Cloudflare Turnstile token
   */
  private async verifyTurnstile(token: string): Promise<void> {
    const secretKey = this.configService.get('TURNSTILE_SECRET_KEY');
    
    if (!secretKey) {
      this.logger.warn('Turnstile secret key not configured');
      return;
    }

    const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        secret: secretKey,
        response: token,
      }),
    });

    const data = await response.json();

    if (!data.success) {
      throw new BadRequestException('CAPTCHA verification failed');
    }
  }

  /**
   * Validate JWT payload
   */
  async validatePayload(payload: TokenPayload): Promise<User | null> {
    const user = await this.prisma.user.findUnique({
      where: { id: payload.sub },
      include: { subscription: true },
    });

    if (!user || user.status !== UserStatus.ACTIVE) {
      return null;
    }

    return user;
  }

  /**
   * Ghost mode - Admin impersonation
   */
  async ghostMode(adminId: string, targetUserId: string): Promise<AuthResponse> {
    const admin = await this.prisma.user.findUnique({
      where: { id: adminId },
    });

    if (!admin || admin.role !== UserRole.SUPERADMIN) {
      throw new UnauthorizedException('Only SuperAdmin can use ghost mode');
    }

    const targetUser = await this.prisma.user.findUnique({
      where: { id: targetUserId },
    });

    if (!targetUser) {
      throw new BadRequestException('Target user not found');
    }

    // Log ghost mode activation
    await this.prisma.auditLog.create({
      data: {
        userId: targetUserId,
        action: 'GHOST_MODE_ACTIVATED',
        details: { impersonatedBy: adminId },
        ipAddress: 'admin-panel',
        userAgent: 'ghost-mode',
      },
    });

    this.logger.warn(`Ghost mode: Admin ${admin.email} impersonating ${targetUser.email}`);

    // Generate tokens for target user
    const tokens = await this.generateTokens(targetUser);
    
    // Add ghost mode indicator
    return {
      ...tokens,
      user: {
        ...tokens.user,
        // @ts-ignore - Add ghost flag
        isGhost: true,
        ghostAdminId: adminId,
      },
    };
  }
}
