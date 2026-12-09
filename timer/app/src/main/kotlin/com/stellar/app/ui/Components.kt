package com.stellar.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.stellar.app.domain.ProfileSource
import com.stellar.app.domain.RunPhase
import com.stellar.app.domain.RunStatus
import com.stellar.app.ui.theme.StellarAmber

@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text.uppercase(),
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        letterSpacing = 1.4.sp,
        modifier = modifier.padding(start = 4.dp, bottom = 8.dp),
    )
}

@Composable
fun StatusChip(status: RunStatus) {
    val container = when (status.phase) {
        RunPhase.IDLE, RunPhase.EXITED -> MaterialTheme.colorScheme.surfaceContainerHighest
        RunPhase.PREPARING, RunPhase.RUNNING -> MaterialTheme.colorScheme.primaryContainer
        RunPhase.PARKED -> StellarAmber.copy(alpha = 0.18f)
        RunPhase.FAILED -> MaterialTheme.colorScheme.errorContainer
    }
    val content = when (status.phase) {
        RunPhase.IDLE, RunPhase.EXITED -> MaterialTheme.colorScheme.onSurfaceVariant
        RunPhase.PREPARING, RunPhase.RUNNING -> MaterialTheme.colorScheme.onPrimaryContainer
        RunPhase.PARKED -> StellarAmber
        RunPhase.FAILED -> MaterialTheme.colorScheme.onErrorContainer
    }
    val dot = when (status.phase) {
        RunPhase.IDLE, RunPhase.EXITED -> MaterialTheme.colorScheme.outline
        RunPhase.PREPARING, RunPhase.RUNNING -> MaterialTheme.colorScheme.primary
        RunPhase.PARKED -> StellarAmber
        RunPhase.FAILED -> MaterialTheme.colorScheme.error
    }
    Surface(color = container, contentColor = content, shape = CircleShape) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
        ) {
            Box(
                Modifier
                    .size(7.dp)
                    .background(dot, CircleShape),
            )
            Spacer(Modifier.width(6.dp))
            Text(status.phase.label, style = MaterialTheme.typography.labelMedium)
        }
    }
}

@Composable
fun InfoRow(
    icon: ImageVector,
    label: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    Row(modifier = modifier, verticalAlignment = Alignment.CenterVertically) {
        Box(
            Modifier
                .size(38.dp)
                .background(MaterialTheme.colorScheme.surfaceContainerHigh, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            androidx.compose.material3.Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(20.dp),
            )
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(
                label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                value,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
fun SourceBadge(source: ProfileSource) {
    val container = when (source) {
        ProfileSource.BUILTIN -> MaterialTheme.colorScheme.secondaryContainer
        ProfileSource.EXTRACTED -> MaterialTheme.colorScheme.tertiaryContainer
        ProfileSource.IMPORTED -> MaterialTheme.colorScheme.surfaceContainerHighest
    }
    val content = when (source) {
        ProfileSource.BUILTIN -> MaterialTheme.colorScheme.onSecondaryContainer
        ProfileSource.EXTRACTED -> MaterialTheme.colorScheme.onTertiaryContainer
        ProfileSource.IMPORTED -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Surface(shape = CircleShape, color = container, contentColor = content) {
        Text(
            source.label,
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
        )
    }
}

@Composable
fun MonoText(
    text: String,
    color: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    size: Int = 12,
    modifier: Modifier = Modifier,
) {
    Text(
        text = text,
        color = color,
        fontFamily = FontFamily.Monospace,
        fontSize = size.sp,
        lineHeight = (size + 5).sp,
        modifier = modifier,
    )
}

@Composable
fun KeyValueRow(
    label: String,
    value: String,
    valueColor: Color = MaterialTheme.colorScheme.onSurface,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier,
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Medium,
            color = valueColor,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
