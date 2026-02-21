/**
 * RYG STREAMING - OTP Controller
 */

import {
  Controller,
  Post,
  Get,
  Body,
  Query,
  UseGuards,
  Req,
  Ip,
  Headers,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { OTPService, ExtractOTPRequest } from './otp.service';
import { JwtAuthGuard } from '../auth/guards/jwt-auth.guard';
import { PlatformType } from '@prisma/client';

class ExtractOtpDto {
  platform: PlatformType;
  targetEmail: string;
}

@Controller('otp')
export class OTPController {
  constructor(private otpService: OTPService) {}

  @Post('extract')
  @UseGuards(JwtAuthGuard)
  @HttpCode(HttpStatus.OK)
  async extractOTP(
    @Body() dto: ExtractOtpDto,
    @Req() req: any,
    @Ip() ip: string,
    @Headers('user-agent') userAgent: string,
  ) {
    const result = await this.otpService.extractOTP({
      platform: dto.platform,
      targetEmail: dto.targetEmail,
      userId: req.user.sub,
      ipAddress: ip,
      userAgent,
    });

    return result;
  }

  @Get('platforms')
  @UseGuards(JwtAuthGuard)
  async getPlatforms() {
    return this.otpService.getPlatformConfigs();
  }

  @Get('history')
  @UseGuards(JwtAuthGuard)
  async getHistory(
    @Req() req: any,
    @Query('limit') limit: string,
  ) {
    return this.otpService.getUserHistory(
      req.user.sub,
      limit ? parseInt(limit, 10) : 10,
    );
  }

  @Post('retry')
  @UseGuards(JwtAuthGuard)
  @HttpCode(HttpStatus.OK)
  async retry(
    @Body('requestId') requestId: string,
    @Req() req: any,
  ) {
    return this.otpService.retryExtraction(requestId, req.user.sub);
  }
}
