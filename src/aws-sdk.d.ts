// The AWS SDK is part of Lambda's Node.js runtime, so this project doesn't install it: no code
// from npm runs in the alarm. These are the types of the few calls that the alarm makes.

declare module "@aws-sdk/client-lambda" {
  export interface FunctionConfiguration {
    Version?: string;
    CodeSha256?: string;
    Handler?: string;
    Runtime?: string;
    Role?: string;
    Layers?: { Arn?: string }[];
    Environment?: { Variables?: Record<string, string>; Error?: { ErrorCode?: string } };
  }
  export interface AliasConfiguration {
    Name?: string;
    FunctionVersion?: string;
    RoutingConfig?: { AdditionalVersionWeights?: Record<string, number> };
  }
  interface Page {
    FunctionName: string;
    Marker?: string | undefined;
  }
  export class ListVersionsByFunctionCommand {
    constructor(input: Page);
    readonly output: { Versions?: FunctionConfiguration[]; NextMarker?: string };
  }
  export class ListAliasesCommand {
    constructor(input: Page);
    readonly output: { Aliases?: AliasConfiguration[]; NextMarker?: string };
  }
  export class LambdaClient {
    send<Output>(command: { readonly output: Output }): Promise<Output>;
  }
}

declare module "@aws-sdk/client-s3" {
  interface Listed {
    Key?: string;
    VersionId?: string;
    LastModified?: Date;
  }
  export class ListObjectVersionsCommand {
    constructor(input: {
      Bucket: string;
      Prefix: string;
      KeyMarker?: string | undefined;
      VersionIdMarker?: string | undefined;
    });
    readonly output: {
      Versions?: Listed[];
      DeleteMarkers?: Listed[];
      IsTruncated?: boolean;
      NextKeyMarker?: string;
      NextVersionIdMarker?: string;
    };
  }
  export class GetObjectCommand {
    constructor(input: { Bucket: string; Key: string; VersionId: string });
    readonly output: { Body?: { transformToString(): Promise<string> } };
  }
  export class S3Client {
    send<Output>(command: { readonly output: Output }): Promise<Output>;
  }
}

declare module "@aws-sdk/client-sns" {
  export class PublishCommand {
    constructor(input: { TopicArn: string; Subject: string; Message: string });
    readonly output: { MessageId?: string };
  }
  export class SNSClient {
    send<Output>(command: { readonly output: Output }): Promise<Output>;
  }
}
