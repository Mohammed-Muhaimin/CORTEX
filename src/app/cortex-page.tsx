"use client";

import { useState, useRef, type ChangeEvent } from 'react';
import type { FC } from 'react';
import {
  AlertTriangle,
  BrainCircuit,
  FileText,
  File,
  Globe,
  Hash,
  Loader2,
  Server,
  ShieldCheck,
  Target,
  Upload,
} from 'lucide-react';

import { generateAttackNarrative } from '@/ai/flows/generate-attack-narrative';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Textarea } from '@/components/ui/textarea';
import { useToast } from '@/hooks/use-toast';

// --- TYPE DEFINITIONS ---
interface MitreTechnique {
  id: string;
  name: string;
}

interface D3fendDefense {
  id: string;
  name: string;
}

interface IoC {
  indicator: string;
  type: 'ip' | 'domain' | 'hash';
  score: number;
}

interface AnalysisResults {
  narrative: string;
  mitre: MitreTechnique[];
  d3fend: D3fendDefense[];
  iocs: IoC[];
}

// --- MOCK DATA (for simulation) ---
const mockMitre: MitreTechnique[] = [
  { id: 'T1566', name: 'Phishing' },
  { id: 'T1059.001', name: 'PowerShell' },
  { id: 'T1071.001', name: 'Web Protocols' },
  { id: 'T1003', name: 'OS Credential Dumping' },
  { id: 'T1110', name: 'Brute Force' },
];

const mockD3fend: D3fendDefense[] = [
  { id: 'D3-SJA', name: 'System Call Analysis' },
  { id: 'D3-PGA', name: 'Process Guise Analysis' },
  { id: 'D3-NDA', name: 'Network Traffic Decryption' },
  { id: 'D3-UBA', name: 'User Behavior Analysis' },
];

const mockIocs: IoC[] = [
  { indicator: '185.125.190.57', type: 'ip', score: 91 },
  { indicator: 'evil-payloads.net', type: 'domain', score: 75 },
  {
    indicator: '123abc456def789abc123def456abc789def123abc456def789abc123def456',
    type: 'hash',
    score: 42,
  },
  { indicator: '198.51.100.10', type: 'ip', score: 12 },
];

const initialInputText = `An adversary, tracked as 'Shadow Coder', has been observed leveraging a spearphishing campaign (T1566). Emails contain a malicious Word document with an embedded macro. Once opened, the macro executes a PowerShell script (T1059.001) to download a payload from a known malicious domain, 'evil-payloads.net'. The payload establishes a C2 channel over HTTPS (T1071.001) to IP 185.125.190.57. The malware is identified by its SHA256 hash: 123abc...def. The goal appears to be initial access and credential dumping (T1003). We've also seen brute force attempts (T1110) against internal services.`;

// --- UI SUB-COMPONENTS ---
const IocIcon: FC<{ type: IoC['type'] }> = ({ type }) => {
  const commonClasses = 'size-4 text-muted-foreground';
  switch (type) {
    case 'ip':
      return <Server className={commonClasses} />;
    case 'domain':
      return <Globe className={commonClasses} />;
    case 'hash':
      return <Hash className={commonClasses} />;
    default:
      return null;
  }
};

const ScoreBadge: FC<{ score: number }> = ({ score }) => {
  let variant: 'destructive' | 'secondary' | 'default' = 'default';
  if (score >= 70) variant = 'destructive';
  else if (score >= 40) variant = 'secondary';

  return <Badge variant={variant} className="w-[60px] text-center justify-center">{score}/100</Badge>;
};

// --- MAIN PAGE COMPONENT ---
export default function CortexPage() {
  const [inputText, setInputText] = useState<string>(initialInputText);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [results, setResults] = useState<AnalysisResults | null>(null);
  const { toast } = useToast();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleAnalyze = async () => {
    if (!inputText.trim()) {
      toast({
        variant: 'destructive',
        title: 'Input Required',
        description: 'Please provide text to analyze.',
      });
      return;
    }
    setIsLoading(true);
    setResults(null);

    try {
      // Simulate multiple async operations
      const [narrativeResult] = await Promise.all([
        generateAttackNarrative({ analysisText: inputText }),
        new Promise((resolve) => setTimeout(resolve, 1500)), // Simulate other API latencies
      ]);

      setResults({
        narrative: narrativeResult.narrative,
        mitre: mockMitre,
        d3fend: mockD3fend,
        iocs: mockIocs,
      });
    } catch (error) {
      console.error('Analysis failed:', error);
      toast({
        variant: 'destructive',
        title: 'Analysis Failed',
        description: 'An unexpected error occurred. Please try again.',
      });
    } finally {
      setIsLoading(false);
    }
  };

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (e) => {
      const text = e.target?.result as string;
      setInputText(text);
      toast({
        title: 'File Loaded',
        description: `Successfully loaded ${file.name}.`,
      });
    };
    reader.onerror = () => {
      toast({
        variant: 'destructive',
        title: 'File Read Error',
        description: `Failed to read ${file.name}.`,
      });
    };
    reader.readAsText(file);

    // Reset file input to allow re-uploading the same file
    event.target.value = '';
  };

  const handleIngestClick = () => {
    fileInputRef.current?.click();
  };

  return (
    <div className="min-h-screen bg-background text-foreground">
      <main className="container mx-auto p-4 md:p-8">
        <header className="mb-8 flex items-center gap-3">
          <BrainCircuit className="size-8 text-primary" />
          <h1 className="text-3xl font-bold font-headline">CORTEX.AI</h1>
        </header>

        <Card className="w-full">
          <CardHeader>
            <CardTitle>Threat Analysis Input</CardTitle>
            <CardDescription>
              Paste unstructured text (logs, reports, articles) or upload a log file to generate a
              cybersecurity analysis.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Textarea
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              placeholder="Paste your threat data here..."
              className="min-h-[150px] font-mono text-sm"
              disabled={isLoading}
            />
          </CardContent>
          <CardFooter className="flex gap-2">
            <Button
              onClick={handleAnalyze}
              disabled={isLoading || !inputText}
              className="w-full sm:w-auto"
            >
              {isLoading ? (
                <>
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                  Analyzing...
                </>
              ) : (
                'Analyze'
              )}
            </Button>
            <Button
              variant="outline"
              disabled={isLoading}
              className="w-full sm:w-auto"
              onClick={handleIngestClick}
            >
              <Upload className="mr-2 h-4 w-4" />
              Ingest Log File
            </Button>
            <input
              type="file"
              ref={fileInputRef}
              onChange={handleFileChange}
              className="hidden"
              accept=".log,.txt,.json,.csv,text/*"
            />
          </CardFooter>
        </Card>

        {isLoading && (
          <div className="mt-8 flex flex-col items-center justify-center gap-4 text-center">
            <Loader2 className="size-12 animate-spin text-primary" />
            <h2 className="text-xl font-semibold">Generating Analysis</h2>
            <p className="text-muted-foreground">
              Please wait while our AI processes the data...
            </p>
          </div>
        )}

        {results && (
          <div className="mt-8 grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileText className="text-primary" />
                  AI Generated Attack Narrative
                </CardTitle>
              </CardHeader>
              <CardContent>
                <p className="leading-relaxed text-muted-foreground">
                  {results.narrative}
                </p>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Target className="text-primary" />
                  MITRE ATT&CK® Techniques
                </CardTitle>
              </CardHeader>
              <CardContent className="flex flex-wrap gap-2">
                {results.mitre.map((technique) => (
                  <Badge variant="secondary" key={technique.id}>
                    {technique.id}: {technique.name}
                  </Badge>
                ))}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <ShieldCheck className="text-primary" />
                  Recommended D3FEND Defenses
                </CardTitle>
              </CardHeader>
              <CardContent className="flex flex-wrap gap-2">
                {results.d3fend.map((defense) => (
                  <Badge variant="secondary" key={defense.id}>
                    {defense.id}: {defense.name}
                  </Badge>
                ))}
              </CardContent>
            </Card>

            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <AlertTriangle className="text-primary" />
                  Indicators of Compromise (IoCs)
                </CardTitle>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[100px]">Type</TableHead>
                      <TableHead>Indicator</TableHead>
                      <TableHead className="w-[120px] text-right">
                        VirusTotal Score
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {results.iocs.map((ioc) => (
                      <TableRow key={ioc.indicator}>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <IocIcon type={ioc.type} />
                            <span className="capitalize">{ioc.type}</span>
                          </div>
                        </TableCell>
                        <TableCell className="font-mono text-sm break-all">
                          {ioc.indicator}
                        </TableCell>
                        <TableCell className="text-right">
                          <ScoreBadge score={ioc.score} />
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </div>
        )}
      </main>
    </div>
  );
}

    