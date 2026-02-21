/**
 * RYG STREAMING - Users Controller
 * Admin user management endpoints
 */

import {
  Controller,
  Get,
  Post,
  Put,
  Delete,
  Body,
  Query,
  Param,
  UseGuards,
} from '@nestjs/common';
import { UsersService, CreateUserDto, UpdateUserDto, CreateSubscriptionDto } from './users.service';
import { JwtAuthGuard } from '../auth/guards/jwt-auth.guard';
import { RolesGuard } from '../common/guards/roles.guard';
import { Roles } from '../common/decorators/roles.decorator';
import { UserRole } from '@prisma/client';

@Controller('users')
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles(UserRole.SUPERADMIN)
export class UsersController {
  constructor(private usersService: UsersService) {}

  @Get()
  async findAll(
    @Query('page') page: string,
    @Query('limit') limit: string,
    @Query('role') role: string,
    @Query('status') status: string,
    @Query('search') search: string,
  ) {
    return this.usersService.findAll(
      page ? parseInt(page, 10) : 1,
      limit ? parseInt(limit, 10) : 50,
      { role, status, search },
    );
  }

  @Get('stats')
  async getStats() {
    return this.usersService.getStats();
  }

  @Get(':id')
  async findById(@Param('id') id: string) {
    return this.usersService.findById(id);
  }

  @Get(':id/activity')
  async getActivity(
    @Param('id') id: string,
    @Query('limit') limit: string,
  ) {
    return this.usersService.getUserActivity(
      id,
      limit ? parseInt(limit, 10) : 50,
    );
  }

  @Post()
  async create(@Body() dto: CreateUserDto) {
    return this.usersService.create(dto);
  }

  @Put(':id')
  async update(
    @Param('id') id: string,
    @Body() dto: UpdateUserDto,
  ) {
    return this.usersService.update(id, dto);
  }

  @Delete(':id')
  async delete(@Param('id') id: string) {
    return this.usersService.delete(id);
  }

  @Post('subscription')
  async createSubscription(@Body() dto: CreateSubscriptionDto) {
    return this.usersService.createSubscription(dto);
  }

  @Put(':id/extend')
  async extendSubscription(
    @Param('id') id: string,
    @Body('days') days: number,
  ) {
    return this.usersService.extendSubscription(id, days);
  }

  @Put(':id/reset-password')
  async resetPassword(
    @Param('id') id: string,
    @Body('password') password: string,
  ) {
    return this.usersService.resetPassword(id, password);
  }
}
