import { Router, Response } from 'express';
import { PrismaClient } from '@prisma/client';
import type { AuthenticatedRequest } from '../types/auth';

const router = Router();
const prisma = new PrismaClient();

// GET /api/teams/by-slug/:slug — lookup by a UNIQUE field other than id.
// BOUNDED OBSERVATION: the matched expression does not establish the calling
// authorization boundary — retained for investigation.
router.get('/teams/by-slug/:slug', async (req: AuthenticatedRequest, res: Response) => {
  const team = await prisma.team.findUnique({
    where: { slug: req.params.slug },
  });
  return res.json({ team });
});

export default router;
