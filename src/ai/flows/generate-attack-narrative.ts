// src/ai/flows/generate-attack-narrative.ts
'use server';

/**
 * @fileOverview Generates a human-readable narrative summary of a cyber attack.
 *
 * - generateAttackNarrative - A function that generates the attack narrative.
 * - GenerateAttackNarrativeInput - The input type for the generateAttackNarrative function.
 * - GenerateAttackNarrativeOutput - The return type for the generateAttackNarrative function.
 */

import {ai} from '@/ai/genkit';
import {z} from 'genkit';

const GenerateAttackNarrativeInputSchema = z.object({
  analysisText: z
    .string()
    .describe(
      'The text to analyze for generating a narrative summary of a cyber attack.'
    ),
});
export type GenerateAttackNarrativeInput = z.infer<
  typeof GenerateAttackNarrativeInputSchema
>;

const GenerateAttackNarrativeOutputSchema = z.object({
  narrative: z
    .string()
    .describe(
      'A human-readable narrative summary of the detected cyber attack.'
    ),
});
export type GenerateAttackNarrativeOutput = z.infer<
  typeof GenerateAttackNarrativeOutputSchema
>;

export async function generateAttackNarrative(
  input: GenerateAttackNarrativeInput
): Promise<GenerateAttackNarrativeOutput> {
  return generateAttackNarrativeFlow(input);
}

const generateAttackNarrativePrompt = ai.definePrompt({
  name: 'generateAttackNarrativePrompt',
  input: {schema: GenerateAttackNarrativeInputSchema},
  output: {schema: GenerateAttackNarrativeOutputSchema},
  prompt: `You are an expert cybersecurity analyst tasked with summarizing cyber attacks.

  Based on the provided analysis text, generate a concise and informative narrative summary of the cyber attack. The summary should clearly explain the attack's context, potential impact, and key events.

  Analysis Text: {{{analysisText}}}
  `,
});

const generateAttackNarrativeFlow = ai.defineFlow(
  {
    name: 'generateAttackNarrativeFlow',
    inputSchema: GenerateAttackNarrativeInputSchema,
    outputSchema: GenerateAttackNarrativeOutputSchema,
  },
  async input => {
    const {output} = await generateAttackNarrativePrompt(input);
    return output!;
  }
);
