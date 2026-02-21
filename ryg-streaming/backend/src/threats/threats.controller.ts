/**
 * RYG STREAMING - Threats Controller
 * Admin-only endpoints for Anti-Kuakers dashboard
 */

import {
  Controller,
  Get,
  Post,
  Delete,
  Body,
  Query,
  UseGuards,
  Req,
} from '@nestjs/common';
import { ThreatsService } from './threats.service';
import { JwtAuthGuard } from '../auth/guards/jwt-auth.guard';
import { RolesGuard } from '../common/guards/roles.guard';
import { Roles } from '../common/decorators/roles.decorator';
import { UserRole } from '@prisma/client';

@Controller('threats')
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles(UserRole.SUPERADMIN)
export class ThreatsController {
  constructor(private threatsService: ThreatsService) {}

  @Get('stats')
  async getStats() {
    return this.threatsService.getStats();
  }

  @Get('recent')
  async getRecent(
    @Query('page') page: string,
    @Query('limit') limit: string,
  ) {
    return this.threatsService.getRecentThreats(
      page ? parseInt(page, 10) : 1,
      limit ? parseInt(limit, 10) : 50,
    );
  }

  @Get('geo')
  async getGeoThreats() {
    return this.threatsService.getGeoThreats();
  }

  @Get('by-ip')
  async getByIP(@Query('ip') ip: string) {
    return this.threatsService.getThreatsByIP(ip);
  }

  @Get('trends')
  async getTrends(@Query('days') days: string) {
    return this.threatsService.getTrends(days ? parseInt(days, 10) : 7);
  }

  @Get('top-sources')
  async getTopSources(@Query('limit') limit: string) {
    return this.threatsService.getTopSources(limit ? parseInt(limit, 10) : 10);
  }

  @Get('banned')
  async getBannedIPs(
    @Query('page') page: string,
    @Query('limit') limit: string,
  ) {
    return this.threatsService.getBannedIPs(
      page ? parseInt(page, 10) : 1,
      limit ? parseInt(limit, 10) : 50,
    );
  }

  @Post('ban')
  async banIP(
    @Body('ip') ip: string,
    @Body('reason') reason: string,
    @Body('hours') hours: number,
    @Req() req: any,
  ) {
    return this.threatsService.banIP(ip, reason, req.user.email, hours);
  }

  @Post('unban')
  async unbanIP(
    @Body('ip') ip: string,
    @Req() req: any,
  ) {
    return this.threatsService.unbanIP(ip, req.user.email);
  }

  @Get('health')
  async getHealth() {
    return this.threatsService.getSystemHealth();
  }

  @Get('realtime')
  async getRealtimeFeed(@Query('lastId') lastId?: string) {
    return this.threatsService.getRealtimeFeed(lastId);
  }
}
