import { Router, Response } from 'express';
import { PrismaClient } from '@prisma/client';

const router = Router();
const prisma = new PrismaClient();

// GET /api/documents/active — a COMPOUND where predicate (no tenant column).
// BOUNDED OBSERVATION: the matched expression does not establish the calling
// authorization boundary — retained for investigation.
router.get('/documents/active', async (_req: any, res: Response) => {
  const docs = await prisma.document.findMany({
    where: {
      status: 'ACTIVE',
      ownerTeamId: { not: null },
    },
  });
  return res.json({ docs });
});

export default router;
