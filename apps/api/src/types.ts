import type { FastifyRequest } from "fastify";

export interface Principal {
  userId: string;
  email: string;
  fullName: string;
  workspaceId: string;
  workspaceName: string;
  workspaceSlug: string;
  workspaceSource: string;
  environmentLabel: string;
  roleKey: string;
  roleName: string;
  permissions: unknown;
  canApprove: boolean;
  sessionId: string;
}

declare module "fastify" {
  interface FastifyRequest {
    principal: Principal | null;
  }
}

export type AuthenticatedRequest = FastifyRequest & { principal: Principal };
