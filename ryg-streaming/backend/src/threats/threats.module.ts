/**
 * RYG STREAMING - Threats Module
 * Anti-Kuakers dashboard and security monitoring
 */

import { Module } from '@nestjs/common';
import { ThreatsService } from './threats.service';
import { ThreatsController } from './threats.controller';
import { PrismaModule } from '../prisma/prisma.module';
import { RedisModule } from '../redis/redis.module';

@Module({
  imports: [PrismaModule, RedisModule],
  providers: [ThreatsService],
  controllers: [ThreatsController],
  exports: [ThreatsService],
})
export class ThreatsModule {}
