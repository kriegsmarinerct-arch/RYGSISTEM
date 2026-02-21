/**
 * RYG STREAMING - Subscription Guard
 * Validates user subscription status before allowing access
 */

import {
  Injectable,
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Logger,
} from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';

@Injectable()
export class SubscriptionGuard implements CanActivate {
  private readonly logger = new Logger(SubscriptionGuard.name);

  constructor(private prisma: PrismaService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest();
    const user = request.user;

    // Skip for public routes or auth routes
    const path = request.url;
    if (
      path.includes('/auth/') ||
      path.includes('/health') ||
      path.includes('/public/')
    ) {
      return true;
    }

    if (!user) {
      throw new ForbiddenException('Authentication required');
    }

    // SuperAdmin bypass
    if (user.role === 'SUPERADMIN') {
      return true;
    }

    // Get user with subscription
    const userWithSub = await this.prisma.user.findUnique({
      where: { id: user.sub },
      include: { subscription: true },
    });

    if (!userWithSub) {
      throw new ForbiddenException('User not found');
    }

    // Check subscription
    if (!userWithSub.subscription) {
      throw new ForbiddenException('No active subscription');
    }

    const subscription = userWithSub.subscription;
    const now = new Date();

    if (subscription.expiresAt < now) {
      // Auto-suspend user
      await this.prisma.user.update({
        where: { id: user.sub },
        data: { status: 'EXPIRED' },
      });

      this.logger.log(`Subscription expired for user: ${user.email}`);
      throw new ForbiddenException('SUBSCRIPTION_EXPIRED');
    }

    // Check daily quota for OTP requests
    if (path.includes('/otp/')) {
      const today = new Date();
      today.setHours(0, 0, 0, 0);

      const todayRequests = await this.prisma.oTPRequest.count({
        where: {
          userId: user.sub,
          requestedAt: { gte: today },
        },
      });

      if (todayRequests >= subscription.maxDailyRequests) {
        throw new ForbiddenException('Daily request limit reached');
      }
    }

    // Attach subscription to request for later use
    request.subscription = subscription;

    return true;
  }
}
