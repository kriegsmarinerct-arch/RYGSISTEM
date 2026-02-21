/**
 * RYG STREAMING - Users Service
 * User management and administration
 */

import { Injectable, Logger, NotFoundException, BadRequestException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { UserRole, UserStatus, SubscriptionTier } from '@prisma/client';
import * as bcrypt from 'bcrypt';

export interface CreateUserDto {
  email: string;
  password: string;
  username: string;
  firstName?: string;
  lastName?: string;
  phone?: string;
  role?: UserRole;
}

export interface UpdateUserDto {
  email?: string;
  username?: string;
  firstName?: string;
  lastName?: string;
  phone?: string;
  role?: UserRole;
  status?: UserStatus;
}

export interface CreateSubscriptionDto {
  userId: string;
  tier: SubscriptionTier;
  days: number;
  maxDailyRequests?: number;
  allowedPlatforms?: string[];
}

@Injectable()
export class UsersService {
  private readonly logger = new Logger(UsersService.name);
  private readonly SALT_ROUNDS = 12;

  constructor(private prisma: PrismaService) {}

  /**
   * Get all users with pagination
   */
  async findAll(page: number = 1, limit: number = 50, filters?: any) {
    const skip = (page - 1) * limit;

    const where: any = {};
    if (filters?.role) where.role = filters.role;
    if (filters?.status) where.status = filters.status;
    if (filters?.search) {
      where.OR = [
        { email: { contains: filters.search, mode: 'insensitive' } },
        { username: { contains: filters.search, mode: 'insensitive' } },
        { firstName: { contains: filters.search, mode: 'insensitive' } },
        { lastName: { contains: filters.search, mode: 'insensitive' } },
      ];
    }

    const [users, total] = await Promise.all([
      this.prisma.user.findMany({
        where,
        skip,
        take: limit,
        orderBy: { createdAt: 'desc' },
        include: {
          subscription: true,
        },
        omit: {
          password: true,
        },
      }),
      this.prisma.user.count({ where }),
    ]);

    return {
      users,
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.ceil(total / limit),
      },
    };
  }

  /**
   * Get user by ID
   */
  async findById(id: string) {
    const user = await this.prisma.user.findUnique({
      where: { id },
      include: {
        subscription: true,
      },
      omit: {
        password: true,
      },
    });

    if (!user) {
      throw new NotFoundException('User not found');
    }

    return user;
  }

  /**
   * Create new user (admin)
   */
  async create(dto: CreateUserDto) {
    // Check if email exists
    const existingEmail = await this.prisma.user.findUnique({
      where: { email: dto.email },
    });
    if (existingEmail) {
      throw new BadRequestException('Email already registered');
    }

    // Check if username exists
    const existingUsername = await this.prisma.user.findUnique({
      where: { username: dto.username },
    });
    if (existingUsername) {
      throw new BadRequestException('Username already taken');
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(dto.password, this.SALT_ROUNDS);

    const user = await this.prisma.user.create({
      data: {
        email: dto.email,
        password: hashedPassword,
        username: dto.username,
        firstName: dto.firstName,
        lastName: dto.lastName,
        phone: dto.phone,
        role: dto.role || UserRole.USER,
        status: UserStatus.ACTIVE,
      },
      omit: {
        password: true,
      },
    });

    this.logger.log(`Admin created user: ${user.email}`);

    return user;
  }

  /**
   * Update user
   */
  async update(id: string, dto: UpdateUserDto) {
    const user = await this.prisma.user.findUnique({
      where: { id },
    });

    if (!user) {
      throw new NotFoundException('User not found');
    }

    // Check email uniqueness if changing
    if (dto.email && dto.email !== user.email) {
      const existing = await this.prisma.user.findUnique({
        where: { email: dto.email },
      });
      if (existing) {
        throw new BadRequestException('Email already in use');
      }
    }

    // Check username uniqueness if changing
    if (dto.username && dto.username !== user.username) {
      const existing = await this.prisma.user.findUnique({
        where: { username: dto.username },
      });
      if (existing) {
        throw new BadRequestException('Username already taken');
      }
    }

    const updated = await this.prisma.user.update({
      where: { id },
      data: dto,
      omit: {
        password: true,
      },
    });

    this.logger.log(`Updated user: ${updated.email}`);

    return updated;
  }

  /**
   * Delete user (soft delete)
   */
  async delete(id: string) {
    const user = await this.prisma.user.findUnique({
      where: { id },
    });

    if (!user) {
      throw new NotFoundException('User not found');
    }

    await this.prisma.user.update({
      where: { id },
      data: {
        status: UserStatus.BANNED,
        deletedAt: new Date(),
      },
    });

    this.logger.log(`Soft deleted user: ${user.email}`);

    return { message: 'User deleted successfully' };
  }

  /**
   * Create subscription for user
   */
  async createSubscription(dto: CreateSubscriptionDto) {
    const user = await this.prisma.user.findUnique({
      where: { id: dto.userId },
    });

    if (!user) {
      throw new NotFoundException('User not found');
    }

    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + dto.days);

    // Delete existing subscription if any
    await this.prisma.subscription.deleteMany({
      where: { userId: dto.userId },
    });

    const subscription = await this.prisma.subscription.create({
      data: {
        userId: dto.userId,
        tier: dto.tier,
        expiresAt,
        maxDailyRequests: dto.maxDailyRequests || 10,
        allowedPlatforms: dto.allowedPlatforms || ['NETFLIX', 'DISNEY_PLUS', 'PRIME_VIDEO'],
      },
    });

    // Update user status
    await this.prisma.user.update({
      where: { id: dto.userId },
      data: { status: UserStatus.ACTIVE },
    });

    this.logger.log(`Created subscription for user: ${user.email}`);

    return subscription;
  }

  /**
   * Extend subscription
   */
  async extendSubscription(userId: string, days: number) {
    const subscription = await this.prisma.subscription.findUnique({
      where: { userId },
    });

    if (!subscription) {
      throw new NotFoundException('No subscription found');
    }

    const currentExpiry = subscription.expiresAt > new Date() 
      ? subscription.expiresAt 
      : new Date();
    
    const newExpiry = new Date(currentExpiry);
    newExpiry.setDate(newExpiry.getDate() + days);

    const updated = await this.prisma.subscription.update({
      where: { userId },
      data: {
        expiresAt: newExpiry,
      },
    });

    // Update user status if was expired
    await this.prisma.user.update({
      where: { id: userId },
      data: { status: UserStatus.ACTIVE },
    });

    this.logger.log(`Extended subscription for user: ${userId} by ${days} days`);

    return updated;
  }

  /**
   * Get user stats
   */
  async getStats() {
    const [
      totalUsers,
      byRole,
      byStatus,
      newToday,
      expiredSubscriptions,
    ] = await Promise.all([
      this.prisma.user.count(),
      this.prisma.user.groupBy({
        by: ['role'],
        _count: { role: true },
      }),
      this.prisma.user.groupBy({
        by: ['status'],
        _count: { status: true },
      }),
      this.prisma.user.count({
        where: {
          createdAt: {
            gte: new Date(Date.now() - 24 * 60 * 60 * 1000),
          },
        },
      }),
      this.prisma.subscription.count({
        where: {
          expiresAt: { lt: new Date() },
        },
      }),
    ]);

    return {
      totalUsers,
      byRole: byRole.reduce((acc, curr) => ({
        ...acc,
        [curr.role]: curr._count.role,
      }), {}),
      byStatus: byStatus.reduce((acc, curr) => ({
        ...acc,
        [curr.status]: curr._count.status,
      }), {}),
      newToday,
      expiredSubscriptions,
    };
  }

  /**
   * Get user activity
   */
  async getUserActivity(userId: string, limit: number = 50) {
    const [otpRequests, auditLogs] = await Promise.all([
      this.prisma.oTPRequest.findMany({
        where: { userId },
        orderBy: { requestedAt: 'desc' },
        take: limit,
      }),
      this.prisma.auditLog.findMany({
        where: { userId },
        orderBy: { createdAt: 'desc' },
        take: limit,
      }),
    ]);

    return {
      otpRequests,
      auditLogs,
    };
  }

  /**
   * Reset user password
   */
  async resetPassword(userId: string, newPassword: string) {
    const user = await this.prisma.user.findUnique({
      where: { id: userId },
    });

    if (!user) {
      throw new NotFoundException('User not found');
    }

    const hashedPassword = await bcrypt.hash(newPassword, this.SALT_ROUNDS);

    await this.prisma.user.update({
      where: { id: userId },
      data: {
        password: hashedPassword,
        passwordChangedAt: new Date(),
      },
    });

    this.logger.log(`Password reset for user: ${user.email}`);

    return { message: 'Password reset successfully' };
  }
}
