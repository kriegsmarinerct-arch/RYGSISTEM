/**
 * RYG STREAMING - Root Application Module
 */

import { Module, MiddlewareConsumer, RequestMethod } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { ThrottlerModule, ThrottlerGuard } from '@nestjs/throttler';
import { APP_GUARD } from '@nestjs/core';
import { JwtModule } from '@nestjs/jwt';

// Modules
import { PrismaModule } from './prisma/prisma.module';
import { AuthModule } from './auth/auth.module';
import { UsersModule } from './users/users.module';
import { OTPModule } from './otp/otp.module';
import { ThreatsModule } from './threats/threats.module';
import { SecurityModule } from './security/security.module';
import { RedisModule } from './redis/redis.module';

// Middleware
import { SecurityMiddleware } from './common/middleware/security.middleware';
import { RateLimitMiddleware } from './common/middleware/rate-limit.middleware';
import { VPNDetectionMiddleware } from './common/middleware/vpn-detection.middleware';

// Guards
import { ThreatDetectionGuard } from './common/guards/threat-detection.guard';
import { SubscriptionGuard } from './common/guards/subscription.guard';

@Module({
  imports: [
    // Configuration
    ConfigModule.forRoot({
      isGlobal: true,
      envFilePath: ['.env', '.env.local'],
    }),

    // Rate Limiting
    ThrottlerModule.forRootAsync({
      imports: [ConfigModule],
      inject: [ConfigService],
      useFactory: (config: ConfigService) => ({
        throttlers: [
          {
            name: 'default',
            ttl: parseInt(config.get('RATE_LIMIT_WINDOW_MS') || '60000'),
            limit: parseInt(config.get('RATE_LIMIT_MAX_REQUESTS') || '5'),
          },
          {
            name: 'otp',
            ttl: 60000, // 1 minute
            limit: 3,   // 3 OTP requests per minute
          },
          {
            name: 'login',
            ttl: 300000, // 5 minutes
            limit: 5,    // 5 login attempts per 5 minutes
          },
        ],
      }),
    }),

    // JWT Configuration
    JwtModule.registerAsync({
      global: true,
      imports: [ConfigModule],
      inject: [ConfigService],
      useFactory: (config: ConfigService) => ({
        secret: config.get('JWT_SECRET'),
        signOptions: {
          expiresIn: config.get('JWT_ACCESS_EXPIRATION') || '15m',
        },
      }),
    }),

    // Database & Cache
    PrismaModule,
    RedisModule,

    // Feature Modules
    AuthModule,
    UsersModule,
    OTPModule,
    ThreatsModule,
    SecurityModule,
  ],
  providers: [
    // Global Guards
    {
      provide: APP_GUARD,
      useClass: ThrottlerGuard,
    },
    {
      provide: APP_GUARD,
      useClass: ThreatDetectionGuard,
    },
    {
      provide: APP_GUARD,
      useClass: SubscriptionGuard,
    },
  ],
})
export class AppModule {
  configure(consumer: MiddlewareConsumer) {
    // Apply security middleware to all routes
    consumer
      .apply(SecurityMiddleware)
      .forRoutes({ path: '*', method: RequestMethod.ALL });

    // Apply VPN/Proxy detection
    consumer
      .apply(VPNDetectionMiddleware)
      .forRoutes(
        { path: 'api/v1/auth/*', method: RequestMethod.ALL },
        { path: 'api/v1/otp/*', method: RequestMethod.ALL },
      );

    // Apply rate limiting to sensitive endpoints
    consumer
      .apply(RateLimitMiddleware)
      .forRoutes(
        { path: 'api/v1/auth/login', method: RequestMethod.POST },
        { path: 'api/v1/otp/extract', method: RequestMethod.POST },
      );
  }
}
