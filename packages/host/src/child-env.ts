// Environment for a child that is not the board service. The database URL is a
// board credential. Copying it into registrar, casting, coordinator, signer,
// trustee, or witness processes would give those processes database access.

export function serviceChildEnv(base: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const env = { ...base };
  const postgres = Boolean(env.VVP_DATABASE_URL) || env.VVP_BOARD === 'postgres';
  delete env.VVP_DATABASE_URL;
  delete env.VVP_BOARD_FAULT;
  if (postgres) env.VVP_BOARD = 'postgres';
  return env;
}
