export interface AWSCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  expiration?: Date;
}

export interface CachedCredentials {
  credentials: AWSCredentials;
  expiration: number;
}

export interface CredentialProvider {
  getCredentials(): Promise<AWSCredentials>;
  validate(): Promise<boolean>;
}
