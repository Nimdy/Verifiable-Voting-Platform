// Environment for a child that is not the board service. The database URL is a
// board credential. Copying it into registrar, casting, coordinator, signer,
// trustee, or witness processes would give those processes database access.

export function serviceChildEnv(base: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const env = { ...base };
  const postgres = Boolean(env.VVP_DATABASE_URL) || env.VVP_BOARD === 'postgres' || Boolean(env.VVP_BOARD_URL);
  delete env.VVP_DATABASE_URL;
  delete env.VVP_BOARD_FAULT;
  delete env.VVP_BOARD_TOKEN_ADMIN;
  delete env.VVP_BOARD_TOKEN_COORDINATOR;
  delete env.VVP_BOARD_TOKEN_CAST;
  delete env.VVP_BOARD_TOKEN_READER;
  delete env.VVP_PREPARE_TOKEN;
  if (postgres) env.VVP_BOARD = 'postgres';
  return env;
}
