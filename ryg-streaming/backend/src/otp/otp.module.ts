/**
 * RYG STREAMING - OTP Module
 * Smart Routing and OTP extraction
 */

import { Module } from '@nestjs/common';
import { OTPService } from './otp.service';
import { OTPController } from './otp.controller';
import { PrismaModule } from '../prisma/prisma.module';
import { RedisModule } from '../redis/redis.module';

@Module({
  imports: [PrismaModule, RedisModule],
  providers: [OTPService],
  controllers: [OTPController],
  exports: [OTPService],
})
export class OTPModule {}
