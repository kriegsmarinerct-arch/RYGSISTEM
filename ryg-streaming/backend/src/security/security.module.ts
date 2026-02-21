/**
 * RYG STREAMING - Security Module
 * Additional security services
 */

import { Module } from '@nestjs/common';
import { SecurityService } from './security.service';
import { PrismaModule } from '../prisma/prisma.module';
import { RedisModule } from '../redis/redis.module';

@Module({
  imports: [PrismaModule, RedisModule],
  providers: [SecurityService],
  exports: [SecurityService],
})
export class SecurityModule {}
