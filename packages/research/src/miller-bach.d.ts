export function runMillerBachExperiment(): {
  status: string;
  result: {
    disagreements: number;
    count: number;
    baselineMs: number;
    candidateMs: number;
    performance: { relation: string };
    votingProfileUnchanged: boolean;
    provesGrh: boolean;
  };
};
